mod ack_authentication;
mod ack_path;
mod ack_quiet;
mod adaptive;
mod amateur_radio;
mod bearer;
#[cfg(feature = "software-crypto")]
mod colliding_groups;
mod direct_resend;
#[cfg(feature = "software-crypto")]
mod emergency_priority;
mod forward_confirmation;
mod immediate_slot;
#[cfg(feature = "payload-admission")]
mod payload_admission;
mod provisional_routes;
mod queue_resilience;
mod retired_addresses;
mod route_reports;
mod routing_reliability;
mod send_shapes;
#[cfg(feature = "sender-admission")]
mod sender_admission;
#[cfg(feature = "software-crypto")]
mod signed_frames;

/// `D_ack` on the test radio, whose frame is 100 ms: how long an
/// acknowledgment quiet period lasts.
const D_ACK_MS: u64 = 25;

/// The test platform with real AES and SHA-256. Under the stub hash every
/// group key derives the same keys, and nothing a signature covers can be
/// told apart.
#[cfg(feature = "software-crypto")]
struct CryptoPlatform;

#[cfg(feature = "software-crypto")]
impl Platform for CryptoPlatform {
    type Identity = DummyIdentity;
    type Aes = umsh_crypto::software::SoftwareAes;
    type Sha = umsh_crypto::software::SoftwareSha256;
    type Radio = DummyRadio;
    type Delay = DummyDelay;
    type Clock = DummyClock;
    type Rng = DummyRng;
    type CounterStore = DummyCounterStore;
    type KeyValueStore = DummyKeyValueStore;
}

#[cfg(feature = "software-crypto")]
type CryptoMac = Mac<CryptoPlatform, 4, 16, 8, 16, 16, 256, 64, 4>;

#[cfg(feature = "software-crypto")]
fn make_crypto_mac() -> CryptoMac {
    use umsh_crypto::software::{SoftwareAes, SoftwareSha256};
    Mac::new(
        DummyRadio::default(),
        CryptoEngine::new(SoftwareAes, SoftwareSha256),
        DummyClock {
            now_ms: Cell::new(123),
        },
        DummyRng(7),
        DummyCounterStore::default(),
        RepeaterConfig::default(),
        OperatingPolicy::default(),
    )
}

use super::*;
use core::convert::Infallible;
use core::{
    cell::{Cell, RefCell},
    future::Future,
    pin::pin,
    task::{Context, Poll, RawWaker, RawWakerVTable, Waker},
};
use embedded_hal_async::delay::DelayNs;
use hamaddr::HamAddr;
use rand::{Rng, TryCryptoRng, TryRng};
use std::collections::BTreeMap;
use umsh_core::{
    FloodHops, GroupHint, GroupKey, NodeHint, OptionNumber, PacketBuilder, PacketHeader,
    PacketType, ParsedOptions, PayloadType, PublicKey, RegionList, RegionOption, RepeaterHint,
    feed_aad, iter_options,
    options::{HopSignal, TraceForm, TraceRecord},
};
use umsh_crypto::{
    AesCipher, AesProvider, CryptoEngine, DerivedGroupKeys, NodeIdentity, PairwiseKeys,
    Sha256Provider, SharedSecret,
};
use umsh_hal::{
    Clock, CounterStore, KeyValueStore, Radio, RxBuffered, RxInfo, RxOrigin, Snr, TxError,
    TxOptions,
};

/// Helper that produces a 32-byte `PublicKey` test peers can pass to
/// `add_peer` without tripping the Ed25519 curve validator.
///
/// When the `software-crypto` feature is enabled (which it is when these
/// tests share a build graph with `umsh-node` and friends), the `seed`
/// byte pattern is run through Ed25519 derivation so the resulting key
/// lies on the curve. Otherwise—for example in pure-`alloc` test
/// builds where the validator is compiled out—the seed bytes are
/// returned verbatim, preserving the previous test wire-image where
/// callers expected `[0xAB; 32]` literally.
fn test_pubkey(seed: u8) -> PublicKey {
    #[cfg(feature = "software-crypto")]
    {
        *umsh_crypto::software::SoftwareIdentity::from_secret_bytes(&[seed; 32]).public_key()
    }
    #[cfg(not(feature = "software-crypto"))]
    {
        PublicKey([seed; 32])
    }
}

/// A forward-secret session's peer for tests that do not judge senders.
#[cfg(feature = "software-crypto")]
fn test_session_peer() -> PfsSessionPeer {
    PfsSessionPeer {
        long_term: test_pubkey(0xCD),
        ephemeral: test_pubkey(0xAB),
    }
}

fn hash_key(hash: u32) -> DupCacheKey {
    DupCacheKey::Hash32 {
        hash,
        route_retry: 0,
    }
}

fn ack_key(hash: u32) -> DupCacheKey {
    DupCacheKey::AckHash32 {
        hash,
        route_retry: 0,
    }
}

#[test]
fn duplicate_cache_evicts_oldest_entry() {
    let mut cache = DuplicateCache::<2>::new();
    cache.insert(hash_key(1), 1);
    cache.insert(hash_key(2), 2);
    cache.insert(hash_key(3), 3);

    assert!(!cache.contains(&hash_key(1), 3));
    assert!(cache.contains(&hash_key(2), 3));
    assert!(cache.contains(&hash_key(3), 3));
}

#[test]
fn duplicate_cache_entries_age_out() {
    let mut cache = DuplicateCache::<4>::new();
    cache.insert(hash_key(1), 1_000);

    assert!(cache.contains(&hash_key(1), 1_000 + DUP_CACHE_TTL_MS - 1));
    assert!(!cache.contains(&hash_key(1), 1_000 + DUP_CACHE_TTL_MS));
}

/// A key repeated inside its window ages from when it was first seen, so a
/// node repeating itself cannot keep its own suppression alive indefinitely.
#[test]
fn duplicate_cache_repeat_does_not_extend_the_window() {
    let mut cache = DuplicateCache::<4>::new();
    cache.insert(hash_key(1), 0);
    cache.insert(hash_key(1), DUP_CACHE_TTL_MS / 2);

    assert!(!cache.contains(&hash_key(1), DUP_CACHE_TTL_MS));
}

/// Ack keys age out on their own short clock, the one the MAC sets; a
/// general key holding the same hash value is a different key on the long
/// clock.
#[test]
fn duplicate_cache_ages_ack_keys_out_fast() {
    let mut cache = DuplicateCache::<4>::new();
    cache.set_ack_ttl_ms(4_000);
    cache.insert(ack_key(7), 1_000);
    cache.insert(hash_key(7), 1_000);

    assert!(cache.contains(&ack_key(7), 4_999));
    assert!(!cache.contains(&ack_key(7), 5_000));
    assert!(cache.contains(&hash_key(7), 5_000));
}

#[test]
fn route_retry_changes_authenticated_duplicate_key_without_changing_mic() {
    let source = DummyIdentity::new([0x11; 32]);
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    let dst = NodeHint([0xAA, 0xBB, 0xCC]);

    let build = |route_retry: Option<&[u8]>| {
        let mut buf = [0u8; 256];
        let builder = PacketBuilder::new(&mut buf)
            .unicast(dst)
            .source_full(source.public_key())
            .frame_counter(7)
            .encrypted()
            .mic_size(umsh_core::MicSize::Mic16);
        let builder = match route_retry {
            Some(value) => builder.option(OptionNumber::RouteRetry, value),
            None => builder,
        };
        let mut packet = builder
            .option(OptionNumber::Trace, &[])
            .payload(b"hello")
            .build()
            .unwrap();
        CryptoEngine::new(DummyAes, DummySha)
            .seal_packet(&mut packet, &keys)
            .unwrap();
        let mut stored: heapless::Vec<u8, 256> = heapless::Vec::new();
        stored.extend_from_slice(packet.as_bytes()).unwrap();
        stored
    };

    let plain = build(None);
    let retried = build(Some(&[]));
    let plain_header = PacketHeader::parse(plain.as_slice()).unwrap();
    let retried_header = PacketHeader::parse(retried.as_slice()).unwrap();

    assert_eq!(
        &plain.as_slice()[plain_header.mic_range.clone()],
        &retried.as_slice()[retried_header.mic_range.clone()]
    );

    let key_plain = duplicate_key_for_secure_frame(plain.as_slice());
    let key_retried = duplicate_key_for_secure_frame(retried.as_slice());

    assert_ne!(key_plain, key_retried);

    // Each count is an identity of its own, and the forwarder's own key
    // agrees with the one computed here.
    let keys: std::vec::Vec<_> = [&[][..], &[2], &[3]]
        .into_iter()
        .map(|value| {
            let frame = build(Some(value));
            let key = duplicate_key_for_secure_frame(frame.as_slice());
            assert_eq!(
                crate::forward_id::forwarding_dup_key(frame.as_slice()),
                Some(key.clone())
            );
            key
        })
        .collect();
    assert_eq!(keys[0], key_retried);
    for (at, key) in keys.iter().enumerate() {
        assert_ne!(*key, key_plain);
        assert!(keys[at + 1..].iter().all(|other| other != key));
    }
    // A byte past the cap reads as the cap, and any other value as 1.
    for (value, count) in [(&[0x2A][..], 3u8), (&[0x00], 1), (&[0x00, 0x02], 1)] {
        assert_eq!(
            duplicate_key_for_secure_frame(build(Some(value)).as_slice()),
            keys[usize::from(count) - 1],
            "{value:02X?}"
        );
    }
}

/// A MAC ack carries no MIC, so its identity is a hash that leaves its
/// dynamic options out; the Route Retry count it echoes still separates the
/// acks of each retry.
#[test]
fn mac_ack_identity_carries_the_route_retry_count() {
    let key = |value: Option<&[u8]>| {
        let mut buf = [0u8; 64];
        let mut builder = PacketBuilder::new(&mut buf).mac_ack([0xA5; 8]);
        if let Some(value) = value {
            builder = builder.option(OptionNumber::RouteRetry, value);
        }
        crate::forward_id::forwarding_dup_key(builder.build().unwrap()).unwrap()
    };
    let hash = match key(None) {
        DupCacheKey::AckHash32 {
            hash,
            route_retry: 0,
        } => hash,
        other => panic!("{other:?}"),
    };
    for (value, count) in [(&[][..], 1), (&[2], 2), (&[3], 3)] {
        assert_eq!(
            key(Some(value)),
            DupCacheKey::AckHash32 {
                hash,
                route_retry: count
            }
        );
    }
}

#[test]
fn mac_ack_duplicate_key_ignores_dynamic_forwarding_fields() {
    let mut direct = [0u8; 256];
    let direct = PacketBuilder::new(&mut direct)
        .mac_ack([0xA5; 8])
        .build()
        .unwrap();
    let mut routed = [0u8; 256];
    let routed = PacketBuilder::new(&mut routed)
        .mac_ack([0xA5; 8])
        .source_route(&[RepeaterHint([0x01, 0x02]), RepeaterHint([0x03, 0x04])])
        .option(OptionNumber::Trace, &[0x09, 0x08, 0x40, 0x14])
        .flood_hops(2)
        .build()
        .unwrap();

    let direct_header = PacketHeader::parse(direct).unwrap();
    let routed_header = PacketHeader::parse(routed).unwrap();

    assert_eq!(
        super::Mac::<DummyPlatform, 4, 16, 8, 16, 16, 256, 64>::forward_dup_key(
            &direct_header,
            direct
        ),
        super::Mac::<DummyPlatform, 4, 16, 8, 16, 16, 256, 64>::forward_dup_key(
            &routed_header,
            routed
        )
    );
}

#[test]
fn forward_duplicate_key_exists_for_every_routable_packet_class() {
    let source = DummyIdentity::new([0x11; 32]);
    let pairwise = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    let group_key = GroupKey([0x5A; 32]);
    let crypto = CryptoEngine::new(DummyAes, DummySha);
    let group_keys = crypto.derive_group_keys(&group_key);
    let dst = NodeHint([0xAA, 0xBB, 0xCC]);

    let mut broadcast = [0u8; 256];
    let broadcast = PacketBuilder::new(&mut broadcast)
        .broadcast()
        .source_full(source.public_key())
        .flood_hops(2)
        .payload(b"hello")
        .build()
        .unwrap();

    let mut mac_ack = [0u8; 256];
    let mac_ack = PacketBuilder::new(&mut mac_ack)
        .mac_ack([0xA5; 8])
        .source_route(&[RepeaterHint([0x01, 0x02]), RepeaterHint([0x03, 0x04])])
        .build()
        .unwrap();

    let unicast = build_received_unicast_frame(
        &source,
        &pairwise,
        &dst,
        b"hello",
        false,
        Some((2, 0)),
        Some(&[RepeaterHint([0x09, 0x08])]),
        Some(&[RepeaterHint([0x01, 0x02]), RepeaterHint([0x03, 0x04])]),
    );

    let group_unicast = build_received_group_unicast_frame(
        &source,
        &pairwise,
        &group_keys,
        &dst,
        b"hello",
        false,
        Some(&[RepeaterHint([0x01, 0x02]), RepeaterHint([0x03, 0x04])]),
    );

    let mut multicast = [0u8; 256];
    let mut multicast = PacketBuilder::new(&mut multicast)
        .multicast(group_keys.group_hint)
        .source_full(source.public_key())
        .frame_counter(11)
        .encrypted()
        .flood_hops(2)
        .payload(b"group")
        .build()
        .unwrap();
    {
        multicast.header().unwrap();
        multicast.as_bytes_mut()[1] = FloodHops::new(2, 0).unwrap().0;
    }
    crypto.seal_packet(&mut multicast, &pairwise).unwrap();

    for frame in [
        broadcast,
        mac_ack,
        unicast.as_slice(),
        group_unicast.as_slice(),
        multicast.as_bytes(),
    ] {
        let header = PacketHeader::parse(frame).unwrap();
        assert!(
            super::Mac::<DummyPlatform, 4, 16, 8, 16, 16, 256, 64>::forward_dup_key(&header, frame)
                .is_some(),
            "routable packet {:?} should have a forwarding duplicate identity",
            header.packet_type()
        );
    }
}

#[test]
fn confirmation_identity_matches_forwarding_identity_for_every_routable_packet_class() {
    let source = DummyIdentity::new([0x11; 32]);
    let pairwise = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    let group_key = GroupKey([0x5A; 32]);
    let crypto = CryptoEngine::new(DummyAes, DummySha);
    let group_keys = crypto.derive_group_keys(&group_key);
    let dst = NodeHint([0xAA, 0xBB, 0xCC]);

    let mut broadcast = [0u8; 256];
    let broadcast = PacketBuilder::new(&mut broadcast)
        .broadcast()
        .source_full(source.public_key())
        .flood_hops(2)
        .payload(b"hello")
        .build()
        .unwrap();

    let mut mac_ack = [0u8; 256];
    let mac_ack = PacketBuilder::new(&mut mac_ack)
        .mac_ack([0xA5; 8])
        .source_route(&[RepeaterHint([0x01, 0x02]), RepeaterHint([0x03, 0x04])])
        .build()
        .unwrap();

    let unicast = build_received_unicast_frame(
        &source,
        &pairwise,
        &dst,
        b"hello",
        true,
        Some((2, 0)),
        Some(&[RepeaterHint([0x09, 0x08])]),
        Some(&[RepeaterHint([0x01, 0x02]), RepeaterHint([0x03, 0x04])]),
    );

    let group_unicast = build_received_group_unicast_frame(
        &source,
        &pairwise,
        &group_keys,
        &dst,
        b"hello",
        true,
        Some(&[RepeaterHint([0x01, 0x02]), RepeaterHint([0x03, 0x04])]),
    );

    let mut multicast = [0u8; 256];
    let mut multicast = PacketBuilder::new(&mut multicast)
        .multicast(group_keys.group_hint)
        .source_full(source.public_key())
        .frame_counter(11)
        .encrypted()
        .flood_hops(2)
        .payload(b"group")
        .build()
        .unwrap();
    {
        multicast.header().unwrap();
        multicast.as_bytes_mut()[1] = FloodHops::new(2, 0).unwrap().0;
    }
    crypto.seal_packet(&mut multicast, &pairwise).unwrap();

    for frame in [
        broadcast,
        mac_ack,
        unicast.as_slice(),
        group_unicast.as_slice(),
        multicast.as_bytes(),
    ] {
        let header = PacketHeader::parse(frame).unwrap();
        assert_eq!(
            super::Mac::<DummyPlatform, 4, 16, 8, 16, 16, 256, 64>::forward_dup_key(&header, frame),
            super::Mac::<DummyPlatform, 4, 16, 8, 16, 16, 256, 64>::confirmation_key(frame),
            "routable packet {:?} should use one shared forwarding/confirmation identity",
            header.packet_type()
        );
    }
}

#[test]
fn replay_window_detects_replay_and_window_expiry() {
    let mut window = ReplayWindow::new();
    let mic = [0x11u8; 8];

    assert_eq!(window.check(10, &mic, 1), ReplayVerdict::Accept);
    window.accept(10, &mic, 1);
    assert_eq!(window.check(10, &mic, 2), ReplayVerdict::Replay);
    assert_eq!(window.check(1, &mic, 2), ReplayVerdict::OutOfWindow);
    window.accept(12, &[0x22; 8], 1);
    // Past the time bound an unspent slot goes stale; a spent one stays spent.
    assert_eq!(
        window.check(11, &mic, crate::REPLAY_STALE_MS + 2),
        ReplayVerdict::Stale
    );
    assert_eq!(
        window.check(10, &mic, crate::REPLAY_STALE_MS + 2),
        ReplayVerdict::Replay
    );
}

#[test]
fn replay_window_accepts_forward_jump_of_eight_without_panicking() {
    let mut window = ReplayWindow::new();
    let mic = [0x22u8; 8];

    window.accept(10, &mic, 1);
    window.accept(18, &mic, 2);

    assert_eq!(window.backward_bitmap, 1 << 7);
}

#[test]
fn replay_window_rejects_replay_after_recent_mic_eviction() {
    let mut window = ReplayWindow::new();

    for counter in 10..=18 {
        let mic = [counter as u8; 8];
        assert_eq!(
            window.check(counter, &mic, counter as u64),
            ReplayVerdict::Accept
        );
        window.accept(counter, &mic, counter as u64);
    }

    assert_eq!(window.recent_mics.len(), crate::RECENT_MIC_CAPACITY);
    assert_eq!(window.check(10, &[10u8; 8], 20), ReplayVerdict::Replay);
}

#[test]
fn duplicate_ack_window_requires_exact_recent_mic_within_eight_counters() {
    let mut window = ReplayWindow::new();
    let original_mic = [0xA5; 8];
    window.accept(10, &original_mic, 1);
    for counter in 11..=18 {
        window.accept(counter, &[counter as u8; 8], counter as u64);
    }

    assert!(window.can_acknowledge_duplicate(10, &original_mic, 19, 0));
    assert!(!window.can_acknowledge_duplicate(10, &[0x5A; 8], 19, 0));

    window.accept(19, &[19; 8], 20);
    assert!(!window.can_acknowledge_duplicate(10, &original_mic, 21, 0));
}

#[test]
fn duplicate_ack_window_uses_modular_counter_distance() {
    let mut window = ReplayWindow::new();
    let mic = [0xA5; 8];
    window.accept(u32::MAX, &mic, 1);
    // Model a highest accepted counter that has wrapped while retaining the
    // recent MIC for the packet immediately before the wrap.
    window.last_accepted = 1;

    assert!(window.can_acknowledge_duplicate(u32::MAX, &mic, 2, 0));
}

/// One ack per transmission, not one per copy: flood duplicates inside
/// the holdoff—of the accepted transmission or of a retransmission—
/// are covered by the ack that transmission already earned.
#[test]
fn duplicate_ack_window_holdoff_paces_flood_copies() {
    let mut window = ReplayWindow::new();
    let mic = [0xA5; 8];
    window.accept(10, &mic, 1_000);
    window.mark_ack_queued(10, &mic, 1_000);

    // Flood copies of the accepted transmission: the acceptance already
    // queued their ack.
    assert!(!window.can_acknowledge_duplicate(10, &mic, 1_800, 2_000));
    assert!(!window.can_acknowledge_duplicate(10, &mic, 2_500, 2_000));

    // A retransmission after the holdoff earns one re-ack...
    assert!(window.can_acknowledge_duplicate(10, &mic, 6_000, 2_000));
    window.mark_ack_queued(10, &mic, 6_000);
    // ...that also covers the retransmission's own flood copies.
    assert!(!window.can_acknowledge_duplicate(10, &mic, 6_700, 2_000));
    assert!(!window.can_acknowledge_duplicate(10, &mic, 7_900, 2_000));

    // A still later retransmission is re-acked again.
    assert!(window.can_acknowledge_duplicate(10, &mic, 9_000, 2_000));
}

/// Only a copy whose original was acknowledged can say the ack was lost.
#[test]
fn duplicate_ack_window_records_whether_the_original_was_acknowledged() {
    let mut window = ReplayWindow::new();
    let mic = [0xA5; 8];
    window.accept(10, &mic, 1_000);
    assert!(!window.duplicate_was_acknowledged(10, &mic, 1_500));
    window.mark_ack_queued(10, &mic, 2_000);
    assert!(window.duplicate_was_acknowledged(10, &mic, 2_500));
    // Not a duplicate at all: a different MIC under the same counter.
    assert!(!window.duplicate_was_acknowledged(10, &[0x5A; 8], 2_500));
}

#[test]
fn receive_one_auto_replies_to_echo_request() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_id = mac.add_peer(*remote.public_key()).unwrap();
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    mac.install_pairwise_keys(local_id, peer_id, keys.clone())
        .unwrap();
    let dst_hint = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();
    let request = encode_echo_command_payload(4, &[9, 8, 7, 6]);
    mac.radio_mut().rx_rssi = -100;
    mac.radio_mut().queue_received_unicast_with_route(
        &remote,
        &keys,
        &dst_hint,
        &request,
        false,
        7,
        None,
        Some(&[]),
        None,
    );

    let handled = block_on(mac.receive_one(|_, _| {})).unwrap();

    assert!(handled);
    let response = mac.tx_queue_mut().pop_next().expect("echo response queued");
    let header = PacketHeader::parse(response.frame.as_slice()).unwrap();
    let options =
        ParsedOptions::extract(response.frame.as_slice(), header.options_range.clone()).unwrap();
    // Weak direct reception does not establish the return link. The
    // response keeps a one-hop fallback and traces any repeater that
    // carries it.
    assert!(
        options.trace.is_some(),
        "the optional return hop needs a trace"
    );
    let payload = decrypt_unicast_payload(response.frame.as_slice(), &keys);
    assert_eq!(
        payload.as_slice(),
        encode_echo_command_payload(5, &[9, 8, 7, 6]).as_slice()
    );
}

/// A group unicast hides both endpoints from anyone without the group key.
/// Answering it as a plain unicast would name the pair the request concealed,
/// so the response stays on the group it arrived on.
#[test]
fn receive_one_answers_a_group_unicast_echo_request_on_the_same_group() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_id = mac.add_peer(*remote.public_key()).unwrap();
    let pairwise = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    let group_key = GroupKey([0x5A; 32]);
    let group_hint = mac.crypto().derive_group_hint(&group_key);
    let group_keys = mac.crypto().derive_group_keys(&group_key);
    mac.install_pairwise_keys(local_id, peer_id, pairwise.clone())
        .unwrap();
    mac.add_group(group_key).unwrap();
    let dst_hint = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();

    mac.radio_mut().queue_received_group_unicast(
        &remote,
        &pairwise,
        &group_keys,
        &dst_hint,
        encode_echo_command_payload(4, &[9, 8, 7, 6]).as_slice(),
        false,
    );

    let handled = block_on(mac.receive_one(|_, _| {})).unwrap();

    assert!(handled);
    let response = mac.tx_queue_mut().pop_next().expect("echo response queued");
    let header = PacketHeader::parse(response.frame.as_slice()).unwrap();
    assert_eq!(
        header.fcf.packet_type(),
        PacketType::GroupUnicast,
        "a group unicast echo request must not be answered off the group"
    );
    assert_eq!(header.group, Some(group_hint));
    let payload = decrypt_group_unicast_payload(response.frame.as_slice(), &pairwise, &group_keys);
    assert_eq!(
        payload.as_slice(),
        encode_echo_command_payload(5, &[9, 8, 7, 6]).as_slice()
    );
}

/// A desynchronized peer heard only through a group is probed only through
/// that group: the resync exchange is provoked by the group's traffic and
/// owes it the same concealment.
#[test]
fn counter_resync_probes_a_group_unicast_peer_on_the_same_group() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_id = mac.add_peer(*remote.public_key()).unwrap();
    let pairwise = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    let group_key = GroupKey([0x5A; 32]);
    let group_hint = mac.crypto().derive_group_hint(&group_key);
    let group_keys = mac.crypto().derive_group_keys(&group_key);
    mac.install_pairwise_keys(local_id, peer_id, pairwise.clone())
        .unwrap();
    mac.add_group(group_key).unwrap();
    let dst_hint = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();

    let key = mac.peer_registry().get(peer_id).unwrap().public_key;
    mac.rx_windows_mut()
        .get_mut(&key)
        .unwrap()
        .replay_window
        .reset(10_000, 1);

    mac.radio_mut().queue_received_group_unicast(
        &remote,
        &pairwise,
        &group_keys,
        &dst_hint,
        b"hello after reboot",
        false,
    );

    assert!(!block_on(mac.receive_one(|_, _| {})).unwrap());

    let queued = mac
        .tx_queue_mut()
        .pop_next()
        .expect("counter resync should queue an echo request");
    let header = PacketHeader::parse(queued.frame.as_slice()).unwrap();
    assert_eq!(header.fcf.packet_type(), PacketType::GroupUnicast);
    assert_eq!(header.group, Some(group_hint));
    let payload = decrypt_group_unicast_payload(queued.frame.as_slice(), &pairwise, &group_keys);
    assert!(
        matches!(payload.as_slice(), [payload_type, 4, ..] if *payload_type == PayloadType::MacCommand as u8),
        "unexpected resync probe payload: {:?}",
        payload.as_slice()
    );
}

/// A ping measures a link, and the signal entries are what make that
/// measurement per-hop. A response that mirrors only the route reports where
/// the frame went without reporting what any of it cost.
#[test]
fn echo_response_mirrors_a_signal_trace_request() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_id = mac.add_peer(*remote.public_key()).unwrap();
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    mac.install_pairwise_keys(local_id, peer_id, keys.clone())
        .unwrap();
    let dst_hint = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();
    let request = encode_echo_command_payload(4, &[9, 8, 7, 6]);
    mac.radio_mut()
        .queue_received_traced_echo_request(&remote, &keys, &dst_hint, &request);

    assert!(block_on(mac.receive_one(|_, _| {})).unwrap());

    let response = mac.tx_queue_mut().pop_next().expect("echo response queued");
    let header = PacketHeader::parse(response.frame.as_slice()).unwrap();
    let options =
        ParsedOptions::extract(response.frame.as_slice(), header.options_range.clone()).unwrap();
    let trace = options
        .trace(response.frame.as_slice())
        .expect("echo response must mirror the request's trace");
    assert!(
        trace.has_signal(),
        "echo response must preserve the request's per-hop signal"
    );
}

/// An echo response takes the MIC size of its request: a ping under a
/// session with forward secrecy carries the session's short MIC, and so
/// does its answer.
#[test]
fn echo_response_mirrors_the_request_mic_size() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_id = mac.add_peer(*remote.public_key()).unwrap();
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    mac.install_pairwise_keys(local_id, peer_id, keys.clone())
        .unwrap();
    let dst_hint = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();
    let request = encode_echo_command_payload(4, &[9, 8, 7, 6]);
    let mut buf = [0u8; 256];
    let mut packet = PacketBuilder::new(&mut buf)
        .unicast(dst_hint)
        .source_full(remote.public_key())
        .frame_counter(7)
        .encrypted()
        .mic_size(umsh_core::MicSize::Mic4)
        .payload(&request)
        .build()
        .unwrap();
    CryptoEngine::new(DummyAes, DummySha)
        .seal_packet(&mut packet, &keys)
        .unwrap();
    mac.radio_mut().queue_received_frame(packet.as_bytes());

    assert!(block_on(mac.receive_one(|_, _| {})).unwrap());

    let response = mac.tx_queue_mut().pop_next().expect("echo response queued");
    let header = PacketHeader::parse(response.frame.as_slice()).unwrap();
    let mic_size = header.sec_info.unwrap().scf.mic_size().unwrap();
    assert_eq!(mic_size, umsh_core::MicSize::Mic4);
}

#[test]
fn peer_registry_looks_up_by_hint_and_updates_route() {
    let mut registry = PeerRegistry::<4>::new();
    let key = test_pubkey(0xA1);
    let peer_id = registry
        .try_insert_or_update(key, PeerHolder::Application)
        .unwrap();

    let matches: heapless::Vec<PeerId, 4> = registry
        .lookup_by_hint(&key.hint())
        .map(|(id, _)| id)
        .collect();
    assert_eq!(matches.as_slice(), &[peer_id]);

    let mut route = heapless::Vec::new();
    route.push(RepeaterHint([1, 2])).unwrap();
    registry.update_route(peer_id, CachedRoute::Source(route.clone()));
    assert_eq!(
        registry.get(peer_id).unwrap().route,
        Some(CachedRoute::Source(route))
    );
}

#[test]
fn group_table_keeps_colliding_keys_apart() {
    let mut table = GroupTable::<2>::new();
    let key_a = GroupKey([0x11; 32]);
    let key_b = GroupKey([0x22; 32]);
    let derived_a = umsh_crypto::DerivedGroupKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
        group_hint: GroupHint([0xAA, 0xBB]),
        group_id: umsh_core::GroupId([0; 32]),
    };
    let derived_b = umsh_crypto::DerivedGroupKeys {
        k_enc: [3; 32],
        k_mic: [4; 32],
        group_hint: GroupHint([0xAA, 0xBB]),
        group_id: umsh_core::GroupId([0; 32]),
    };

    table.try_add(key_a, derived_a.clone()).unwrap();
    table.try_add(key_b, derived_b.clone()).unwrap();

    // A colliding key leaves the first in place.
    let stored: std::vec::Vec<_> = table
        .lookup_by_hint(&derived_b.group_hint)
        .map(|group| group.group_key)
        .collect();
    assert_eq!(stored, [key_a, key_b]);

    // The same key again refreshes its own entry.
    let refreshed = umsh_crypto::DerivedGroupKeys {
        k_enc: [5; 32],
        ..derived_a
    };
    table.try_add(key_a, refreshed).unwrap();
    assert_eq!(table.len(), 2);
    assert_eq!(table.lookup_by_key(&key_a).unwrap().derived.k_enc, [5; 32]);
}

#[test]
fn send_options_default_to_encrypted_flooded_mic16() {
    let options = SendOptions::default();
    assert_eq!(options.mic_size, umsh_core::MicSize::Mic16);
    assert!(options.encrypted);
    assert!(!options.ack_requested);
    assert_eq!(options.flood_hops, Some(5));
    assert!(options.source_route.is_none());
}

#[test]
fn send_options_copy_source_route_and_reject_oversize_routes() {
    let route = [RepeaterHint([1, 2]), RepeaterHint([3, 4])];
    let options = SendOptions::default()
        .try_with_source_route(&route)
        .unwrap();
    assert_eq!(options.source_route.unwrap().as_slice(), &route);

    let too_long = [RepeaterHint([9, 9]); crate::MAX_SOURCE_ROUTE_HINTS + 1];
    assert_eq!(
        SendOptions::default().try_with_source_route(&too_long),
        Err(CapacityError)
    );
}

#[test]
fn a_direct_send_starts_with_one_resend() {
    let resend: ResendRecord = ResendRecord::try_new(b"hello", None).unwrap();
    let pending = PendingAck::direct([0xAA; 16], test_pubkey(0x11), resend);
    assert_eq!(pending.state, AckState::Queued);
    assert_eq!(pending.max_retries, crate::MAX_DIRECT_RESENDS);
}

#[test]
fn a_forwarded_send_starts_with_the_whole_ladder() {
    let resend: ResendRecord =
        ResendRecord::try_new(b"hello", Some(&[RepeaterHint([1, 2])])).unwrap();
    let pending = PendingAck::forwarded([0xBB; 16], test_pubkey(0x22), resend);
    assert_eq!(pending.state, AckState::Queued);
    assert_eq!(pending.max_retries, crate::MAX_FORWARD_RETRIES);
}

#[test]
fn tx_queue_pops_highest_priority_first_then_fifo_within_priority() {
    let mut queue = TxQueue::<8>::new();
    queue
        .enqueue(TxPriority::Application, b"app-a", None, None)
        .unwrap();
    queue
        .enqueue(TxPriority::Retry, b"retry", Some(SendReceipt(1)), None)
        .unwrap();
    queue
        .enqueue(TxPriority::ImmediateAck, b"ack", None, None)
        .unwrap();
    queue
        .enqueue(TxPriority::Application, b"app-b", None, None)
        .unwrap();

    assert_eq!(queue.pop_next().unwrap().frame.as_slice(), b"ack");
    assert_eq!(queue.pop_next().unwrap().frame.as_slice(), b"retry");
    assert_eq!(queue.pop_next().unwrap().frame.as_slice(), b"app-a");
    assert_eq!(queue.pop_next().unwrap().frame.as_slice(), b"app-b");
    assert!(queue.is_empty());
}

/// An entry still waiting out its `not_before_ms` is not in the running: the
/// best entry among those whose time has come is served, whatever outranks
/// it further back in the queue. The deadline reported for the sleeper is
/// always the next one still ahead, never one already passed.
#[test]
fn tx_queue_pop_ready_serves_the_best_entry_that_is_due() {
    let mut queue = TxQueue::<8>::new();
    queue
        .enqueue_with_state(TxPriority::Forward, b"fwd", None, None, 1_000, 0, 0)
        .unwrap();
    queue
        .enqueue_with_state(TxPriority::Retry, b"retry", None, None, 500, 0, 0)
        .unwrap();
    queue
        .enqueue(TxPriority::Application, b"app", None, None)
        .unwrap();

    assert_eq!(queue.pop_ready(100).unwrap().frame.as_slice(), b"app");
    assert!(queue.pop_ready(100).is_none());
    assert!(!queue.has_ready(100));
    assert_eq!(queue.next_deferred_ms(100), Some(500));

    assert_eq!(queue.pop_ready(500).unwrap().frame.as_slice(), b"retry");
    assert_eq!(queue.next_deferred_ms(500), Some(1_000));

    assert_eq!(queue.pop_ready(1_000).unwrap().frame.as_slice(), b"fwd");
    assert!(queue.next_deferred_ms(1_000).is_none());
    assert!(queue.is_empty());
}

#[test]
fn identity_slot_rejects_pending_ack_when_table_is_full() {
    let identity = LocalIdentity::LongTerm(DummyIdentity::new([0x44; 32]));
    let mut slot = IdentitySlot::<DummyIdentity, 4, 1>::new(identity, 0, None);
    let resend: ResendRecord = ResendRecord::try_new(b"hello", None).unwrap();

    let receipt = slot.next_receipt();
    slot.try_insert_pending_ack(
        receipt,
        PendingAck::direct([0xAA; 16], PublicKey([1; 32]), resend.clone()),
    )
    .unwrap();
    let second_receipt = slot.next_receipt();

    assert_eq!(
        slot.try_insert_pending_ack(
            second_receipt,
            PendingAck::direct([0xBB; 16], PublicKey([2; 32]), resend)
        ),
        Err(PendingAckError::TableFull)
    );
}

#[test]
fn mac_adds_identities_peers_and_groups() {
    let mut mac = make_mac();

    let id_a = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let id_b = mac.add_identity(DummyIdentity::new([0x20; 32])).unwrap();
    let peer = mac.add_peer(test_pubkey(0xAB)).unwrap();
    mac.add_group(GroupKey([0x5A; 32])).unwrap();

    assert_eq!(id_a, LocalIdentityId(0));
    assert_eq!(id_b, LocalIdentityId(1));
    assert_eq!(mac.identity_count(), 2);
    // The hint is the first three bytes of the identity's public key.
    // (Compute the expectation from the actual key rather than the seed:
    // under `software-crypto` the DummyIdentity seed derives a real Ed25519
    // public key rather than being used verbatim.)
    let id_b_key = *mac.identity(id_b).unwrap().identity().public_key();
    assert_eq!(
        mac.identity(id_b).unwrap().identity().hint(),
        umsh_core::NodeHint([id_b_key.0[0], id_b_key.0[1], id_b_key.0[2]])
    );
    assert_eq!(
        mac.peer_registry().get(peer).unwrap().public_key,
        test_pubkey(0xAB)
    );
    assert_eq!(mac.groups().len(), 1);
}

#[test]
fn remove_group_by_key() {
    let mut mac = make_mac();
    let key = GroupKey([0x5A; 32]);
    mac.add_group(key).unwrap();
    assert_eq!(mac.groups().len(), 1);

    assert!(mac.remove_group(&key));
    assert_eq!(mac.groups().len(), 0);
    // Removing an absent key reports false rather than failing.
    assert!(!mac.remove_group(&key));

    // The slot is genuinely free again.
    mac.add_group(key).unwrap();
    assert_eq!(mac.groups().len(), 1);
}

#[test]
fn remove_peer_rekeys_swap_moved_peer_state() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let first_key = test_pubkey(0xAB);
    let second_key = test_pubkey(0xCD);
    let first_id = mac.add_peer(first_key).unwrap();
    let second_id = mac.add_peer(second_key).unwrap();
    mac.install_pairwise_keys(
        local_id,
        first_id,
        PairwiseKeys {
            k_enc: [1; 32],
            k_mic: [2; 32],
        },
    )
    .unwrap();
    mac.install_pairwise_keys(
        local_id,
        second_id,
        PairwiseKeys {
            k_enc: [3; 32],
            k_mic: [4; 32],
        },
    )
    .unwrap();

    // Removing the first peer swap-moves the second into its slot; the
    // second peer's crypto state must follow its new PeerId.
    assert!(mac.remove_peer(&first_key));
    assert!(mac.peer_registry().lookup_by_key(&first_key).is_none());
    let (moved_id, moved) = mac.peer_registry().lookup_by_key(&second_key).unwrap();
    assert_eq!(moved_id, first_id);
    assert_eq!(moved.public_key, second_key);
    let state = mac
        .identity(local_id)
        .unwrap()
        .peer_crypto()
        .get(&moved_id)
        .expect("moved peer keeps its crypto state under its new id");
    assert_eq!(state.pairwise_keys.k_enc, [3; 32]);
    // Nothing may linger under the vacated identifier's old key material.
    assert!(
        mac.identity(local_id)
            .unwrap()
            .peer_crypto()
            .get(&second_id)
            .is_none()
    );

    // Removing an absent peer reports false; re-adding reuses the free slot.
    assert!(!mac.remove_peer(&first_key));
    let readded = mac.add_peer(first_key).unwrap();
    assert_eq!(readded, second_id);
    assert!(
        mac.identity(local_id)
            .unwrap()
            .peer_crypto()
            .get(&readded)
            .is_none(),
        "a re-added peer starts without crypto state"
    );

    // Unicast to the moved peer still works through its re-keyed state.
    assert!(
        mac.queue_unicast(
            local_id,
            &second_key,
            b"still works",
            &SendOptions::default()
        )
        .is_ok()
    );
}

#[test]
fn remove_last_peer_needs_no_rekey() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let first_key = test_pubkey(0xAB);
    let second_key = test_pubkey(0xCD);
    let first_id = mac.add_peer(first_key).unwrap();
    let second_id = mac.add_peer(second_key).unwrap();
    mac.install_pairwise_keys(
        local_id,
        second_id,
        PairwiseKeys {
            k_enc: [3; 32],
            k_mic: [4; 32],
        },
    )
    .unwrap();

    assert!(mac.remove_peer(&second_key));
    assert!(mac.peer_registry().lookup_by_key(&second_key).is_none());
    assert!(
        mac.identity(local_id)
            .unwrap()
            .peer_crypto()
            .get(&second_id)
            .is_none()
    );
    // The remaining peer is untouched.
    let (kept_id, kept) = mac.peer_registry().lookup_by_key(&first_key).unwrap();
    assert_eq!(kept_id, first_id);
    assert_eq!(kept.public_key, first_key);
}

fn holds_of<const N: usize, const H: usize>(
    registry: &PeerRegistry<N, H>,
    key: &PublicKey,
) -> Option<PeerHolds> {
    registry.lookup_by_key(key).map(|(_, peer)| peer.holds)
}

/// A contact added while a session holds the same key outlives the session,
/// and the session's hold outlives the contact's removal.
#[test]
fn a_peer_slot_stays_until_its_last_holder_lets_go() {
    let mut mac = make_mac();
    let key = test_pubkey(0xAB);

    mac.hold_peer(key, PeerHolder::Session).unwrap();
    mac.add_peer(key).unwrap();
    assert_eq!(holds_of(mac.peer_registry(), &key).unwrap().count(), 2);
    assert!(mac.release_peer(&key, PeerHolder::Session));
    let holds = holds_of(mac.peer_registry(), &key).expect("the contact keeps the slot");
    assert!(holds.by_application());
    assert_eq!(holds.sessions(), 0);
    assert!(mac.remove_peer(&key));
    assert!(holds_of(mac.peer_registry(), &key).is_none());

    // Two sessions and a contact: each lets go of its own hold only.
    mac.add_peer(key).unwrap();
    mac.hold_peer(key, PeerHolder::Session).unwrap();
    mac.hold_peer(key, PeerHolder::Session).unwrap();
    assert!(mac.remove_peer(&key));
    assert_eq!(holds_of(mac.peer_registry(), &key).unwrap().sessions(), 2);
    assert!(!mac.remove_peer(&key), "the contact is already gone");
    assert!(mac.release_peer(&key, PeerHolder::Session));
    assert!(holds_of(mac.peer_registry(), &key).is_some());
    assert!(mac.release_peer(&key, PeerHolder::Session));
    assert!(holds_of(mac.peer_registry(), &key).is_none());
}

/// The application holds a contact once, however often it adds it.
#[test]
fn adding_a_contact_again_holds_it_once() {
    let mut mac = make_mac();
    let key = test_pubkey(0xAB);
    mac.add_peer(key).unwrap();
    mac.add_peer(key).unwrap();
    assert_eq!(holds_of(mac.peer_registry(), &key).unwrap().count(), 1);
    assert!(mac.remove_peer(&key));
    assert!(holds_of(mac.peer_registry(), &key).is_none());
}

/// A session gives back only a hold it took: a stray release leaves a
/// contact and a learned peer in place. The application may still remove a
/// learned peer nobody holds.
#[test]
fn a_session_never_removes_a_peer_it_does_not_hold() {
    let mut mac = make_mac();
    let contact = test_pubkey(0xAB);
    let learned = test_pubkey(0xBC);
    mac.add_peer(contact).unwrap();
    mac.ensure_transient_peer(&learned).unwrap();

    assert!(!mac.release_peer(&contact, PeerHolder::Session));
    assert!(!mac.release_peer(&learned, PeerHolder::Session));
    assert!(
        holds_of(mac.peer_registry(), &contact)
            .unwrap()
            .by_application()
    );
    assert!(!holds_of(mac.peer_registry(), &learned).unwrap().is_held());

    assert!(mac.remove_peer(&learned));
    assert!(holds_of(mac.peer_registry(), &learned).is_none());
}

/// A slot a session holds is never recycled for a learned peer.
#[test]
fn a_session_held_peer_is_never_evicted() {
    let mut mac = make_small_peer_mac::<1>();
    let held = test_pubkey(0xAB);
    let stranger = test_pubkey(0xBC);
    mac.hold_peer(held, PeerHolder::Session).unwrap();

    assert!(mac.ensure_transient_peer(&stranger).is_err());
    assert!(holds_of(mac.peer_registry(), &held).is_some());
    assert!(holds_of(mac.peer_registry(), &stranger).is_none());
}

#[test]
fn new_identity_starts_with_random_frame_counter() {
    let mut mac = make_mac();

    let first_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let second_id = mac.add_identity(DummyIdentity::new([0x20; 32])).unwrap();

    assert_eq!(
        mac.identity(first_id).unwrap().frame_counter(),
        u32::from_le_bytes([7, 8, 9, 10])
    );
    assert_eq!(
        mac.identity(second_id).unwrap().frame_counter(),
        u32::from_le_bytes([11, 12, 13, 14])
    );
}

#[test]
fn random_initial_frame_counter_never_uses_zero_sentinel() {
    assert_eq!(crate::coordinator::nonzero_initial_frame_counter(0), 1);
    assert_eq!(
        crate::coordinator::nonzero_initial_frame_counter(0xA5A5_5A5A),
        0xA5A5_5A5A
    );
}

#[test]
fn persisted_counter_load_overrides_random_initial_counter() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();

    assert_eq!(
        mac.identity(local_id).unwrap().frame_counter(),
        u32::from_le_bytes([7, 8, 9, 10])
    );

    // The persistence context is the identity's actual public key (which
    // under `software-crypto` is derived from the seed, not the seed itself).
    let context = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .0
        .to_vec();
    mac.counter_store().loaded.borrow_mut().insert(context, 128);

    let loaded = block_on(mac.load_persisted_counter(local_id)).unwrap();

    assert_eq!(loaded, 128);
    assert_eq!(mac.identity(local_id).unwrap().frame_counter(), 128);
    assert!(mac.counter_store().stored.borrow().is_empty());
    assert_eq!(mac.counter_store().flushes.get(), 0);
}

#[cfg(feature = "software-crypto")]
#[test]
fn new_ephemeral_identity_starts_with_random_frame_counter() {
    let mut mac = make_mac();
    let parent_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let ephemeral = umsh_crypto::software::SoftwareIdentity::from_secret_bytes(&[0x55; 32]);

    let ephemeral_id = mac
        .register_ephemeral(parent_id, ephemeral, test_session_peer())
        .unwrap();

    assert_eq!(
        mac.identity(ephemeral_id).unwrap().frame_counter(),
        u32::from_le_bytes([11, 12, 13, 14])
    );
}

#[test]
fn queue_unicast_requires_installed_pairwise_keys() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let peer_key = test_pubkey(0xAB);
    let _peer_id = mac.add_peer(peer_key).unwrap();

    assert_eq!(
        mac.queue_unicast(local_id, &peer_key, b"hello", &SendOptions::default()),
        Err(SendError::PairwiseKeysMissing)
    );
}

#[test]
fn queue_unicast_enqueues_frame_and_pending_ack() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let peer_key = test_pubkey(0xAB);
    let peer_id = mac.add_peer(peer_key).unwrap();
    mac.install_pairwise_keys(
        local_id,
        peer_id,
        PairwiseKeys {
            k_enc: [1; 32],
            k_mic: [2; 32],
        },
    )
    .unwrap();

    let receipt = mac
        .queue_unicast(
            local_id,
            &peer_key,
            b"hello",
            &SendOptions::default().with_ack_requested(true).no_flood(),
        )
        .unwrap()
        .unwrap();

    assert_eq!(mac.tx_queue().len(), 1);
    assert!(
        mac.identity(local_id)
            .unwrap()
            .pending_ack(&receipt)
            .is_some()
    );
}

/// A removed session identity's queued frames still air, once each, as
/// frames no identity owns: a parting word goes, and a later identity
/// given the slot, whose receipts start over, never hears of them. Other
/// identities' frames are untouched.
#[cfg(feature = "software-crypto")]
#[test]
fn removing_an_ephemeral_identity_lets_go_of_its_queued_frames() {
    let mut mac = make_mac();
    let parent_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let ephemeral = umsh_crypto::software::SoftwareIdentity::from_secret_bytes(&[0x55; 32]);
    let ephemeral_id = mac
        .register_ephemeral(parent_id, ephemeral, test_session_peer())
        .unwrap();
    let peer_key = test_pubkey(0xAB);
    let peer_id = mac.add_peer(peer_key).unwrap();
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    mac.install_pairwise_keys(parent_id, peer_id, keys.clone())
        .unwrap();
    mac.install_pairwise_keys(ephemeral_id, peer_id, keys)
        .unwrap();
    let options = SendOptions::default().with_ack_requested(true).no_flood();
    mac.queue_unicast(parent_id, &peer_key, b"long-term", &options)
        .unwrap();
    mac.queue_unicast(ephemeral_id, &peer_key, b"session", &options)
        .unwrap();
    assert_eq!(mac.tx_queue().len(), 2);

    assert!(mac.remove_ephemeral(ephemeral_id));

    assert_eq!(mac.tx_queue().len(), 2);
    assert!(
        !mac.tx_queue()
            .contains_matching(|entry| entry.identity_id == Some(ephemeral_id))
    );
    assert!(mac.tx_queue().contains_matching(|entry| {
        entry.identity_id.is_none() && entry.receipt.is_none() && entry.frame_counter.is_none()
    }));
    assert!(
        mac.tx_queue().contains_matching(
            |entry| entry.identity_id == Some(parent_id) && entry.receipt.is_some()
        )
    );
}

/// Receipts are numbered per identity, so a session identity's first send
/// shares its receipt with one of its parent's. Each still starts its own
/// wait for an acknowledgment when it airs: neither is left queued, to be
/// reclaimed as lost and failed.
#[cfg(feature = "software-crypto")]
#[test]
fn sends_sharing_a_receipt_across_identities_each_await_their_ack() {
    let mut mac = make_mac();
    let parent_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let ephemeral = umsh_crypto::software::SoftwareIdentity::from_secret_bytes(&[0x55; 32]);
    let ephemeral_id = mac
        .register_ephemeral(parent_id, ephemeral, test_session_peer())
        .unwrap();
    let peer_key = test_pubkey(0xAB);
    let peer_id = mac.add_peer(peer_key).unwrap();
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    mac.install_pairwise_keys(parent_id, peer_id, keys.clone())
        .unwrap();
    mac.install_pairwise_keys(ephemeral_id, peer_id, keys)
        .unwrap();
    let options = SendOptions::default().with_ack_requested(true).no_flood();
    let parent_receipt = mac
        .queue_unicast(parent_id, &peer_key, b"long-term", &options)
        .unwrap()
        .unwrap();
    let session_receipt = mac
        .queue_unicast(ephemeral_id, &peer_key, b"session", &options)
        .unwrap()
        .unwrap();
    assert_eq!(parent_receipt, session_receipt);

    let t_frame = u64::from(mac.radio_mut().t_frame_ms());
    block_on(mac.transmit_next(&mut |_, _| {})).unwrap();
    mac.clock().advance_ms(t_frame + 1);
    block_on(mac.transmit_next(&mut |_, _| {})).unwrap();
    assert_eq!(mac.radio().transmitted.len(), 2);

    for id in [parent_id, ephemeral_id] {
        let state = mac
            .identity(id)
            .unwrap()
            .pending_ack(&parent_receipt)
            .map(|pending| pending.state);
        assert!(
            matches!(state, Some(AckState::AwaitingConfirmation { .. })),
            "{id:?}: {state:?}"
        );
    }
    let mut abandoned = false;
    mac.service_pending_ack_timeouts(|_, event| {
        abandoned |= matches!(event, crate::MacEventRef::TxAbandoned { .. });
    });
    assert!(!abandoned);
}

/// A host that outlives its MAC can put back a route it learned through
/// an earlier one, which is what keeps a tool invoked once per command
/// from re-flooding for a path it knew a second ago.
#[test]
fn a_learned_route_can_be_put_back_for_a_registered_peer() {
    let mac = umsh_sync::AsyncRefCell::new(make_mac());
    let handle = MacHandle::new(&mac);

    block_on(async {
        let peer_key = test_pubkey(0xC4);
        let route = CachedRoute::Source(
            heapless::Vec::from_slice(&[RepeaterHint([0xA1, 0xB2]), RepeaterHint([0xC3, 0xD4])])
                .unwrap(),
        );

        // Nothing is talking to this peer yet, so there is nowhere to put
        // a route and saying so beats registering one behind the caller.
        assert!(!handle.restore_peer_route(&peer_key, route.clone()).await);
        assert_eq!(handle.peer_route(&peer_key).await, None);

        handle.add_peer(peer_key).await.unwrap();
        assert!(handle.restore_peer_route(&peer_key, route.clone()).await);
        assert_eq!(handle.peer_route(&peer_key).await, Some(route));

        // And it is ordinary cached state afterwards: clearing discards it.
        assert!(handle.clear_peer_route(&peer_key).await);
        assert_eq!(handle.peer_route(&peer_key).await, None);
    });
}

#[test]
fn mac_handle_clones_share_send_queue_state() {
    let mac = umsh_sync::AsyncRefCell::new(make_mac());
    let handle = MacHandle::new(&mac);
    #[allow(clippy::clone_on_copy, reason = "cloning is what this test is about")]
    let handle_clone = handle.clone();

    let (local_id, peer_id, peer_key, receipt) = block_on(async {
        let local_id = handle
            .add_identity(DummyIdentity::new([0x10; 32]))
            .await
            .unwrap();
        let peer_key = test_pubkey(0xAB);
        let peer_id = handle_clone.add_peer(peer_key).await.unwrap();
        handle
            .install_pairwise_keys(
                local_id,
                peer_id,
                PairwiseKeys {
                    k_enc: [1; 32],
                    k_mic: [2; 32],
                },
            )
            .await
            .unwrap();

        let receipt = handle_clone
            .send_unicast(
                local_id,
                &peer_key,
                b"hello",
                &SendOptions::default().with_ack_requested(true).no_flood(),
            )
            .await
            .unwrap()
            .unwrap();
        (local_id, peer_id, peer_key, receipt)
    });
    let _ = peer_id;
    let _ = peer_key;

    let borrowed = mac.try_borrow().expect("handle should have released cell");
    assert_eq!(borrowed.tx_queue().len(), 1);
    assert!(
        borrowed
            .identity(local_id)
            .unwrap()
            .pending_ack(&receipt)
            .is_some()
    );
}

#[test]
fn send_unicast_auto_derives_pairwise_state_on_first_contact() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let peer_key = test_pubkey(0xAB);
    let peer_id = mac.add_peer(peer_key).unwrap();

    let receipt = block_on(mac.send_unicast(
        local_id,
        &peer_key,
        b"hello",
        &SendOptions::default().with_ack_requested(true).no_flood(),
    ))
    .unwrap()
    .unwrap();

    let slot = mac.identity(local_id).unwrap();
    let derived = slot.peer_crypto().get(&peer_id).unwrap();
    let expected = mac.crypto().derive_pairwise_keys(
        &SharedSecret([0u8; 32]),
        mac.identity(local_id).unwrap().identity().public_key(),
        &peer_key,
    );
    assert_eq!(derived.pairwise_keys.k_enc, expected.k_enc);
    assert_eq!(derived.pairwise_keys.k_mic, expected.k_mic);
    assert!(slot.pending_ack(&receipt).is_some());
    assert_eq!(mac.tx_queue().len(), 1);
}

#[test]
fn queue_group_unicast_requires_known_group() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let peer_key = test_pubkey(0xAB);
    let peer_id = mac.add_peer(peer_key).unwrap();
    mac.install_pairwise_keys(
        local_id,
        peer_id,
        PairwiseKeys {
            k_enc: [1; 32],
            k_mic: [2; 32],
        },
    )
    .unwrap();

    assert_eq!(
        mac.queue_group_unicast(
            local_id,
            &peer_key,
            &GroupKey([0xAA; 32]),
            b"hello",
            &SendOptions::default()
        ),
        Err(SendError::GroupMissing)
    );
}

/// Options go on the wire in ascending number order, so an originated frame
/// that carries both a region code (11) and an operator callsign (4) only
/// builds if the callsign is emitted first.
#[test]
fn originated_frame_carries_both_a_region_code_and_an_operator_callsign() {
    let mut mac = make_mac();
    mac.operating_policy_mut().operator_callsign =
        Some(HamAddr::try_from_callsign("KZ2X").unwrap());
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();

    mac.queue_broadcast(
        local_id,
        b"hello",
        &SendOptions::default().with_regions(umsh_core::RegionList::one([0x78, 0x53])),
    )
    .unwrap();

    let frame = mac.tx_queue_mut().pop_next().unwrap();
    let frame = frame.frame.as_slice();
    let header = PacketHeader::parse(frame).unwrap();
    let numbers: heapless::Vec<u16, 8> = umsh_core::iter_options(frame, header.options_range)
        .map(|entry| entry.unwrap().0)
        .collect();

    assert_eq!(
        numbers.as_slice(),
        &[
            OptionNumber::OperatorCallsign.as_u16(),
            OptionNumber::Region.as_u16()
        ]
    );
}

#[test]
fn licensed_only_mode_rejects_encrypted_unicast() {
    let mut mac = make_mac();
    mac.operating_policy_mut().amateur_radio_mode = AmateurRadioMode::LicensedOnly;
    mac.operating_policy_mut().operator_callsign =
        Some(HamAddr::try_from_callsign("KZ2X").unwrap());

    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let peer_key = test_pubkey(0xAB);
    let peer_id = mac.add_peer(peer_key).unwrap();
    mac.install_pairwise_keys(
        local_id,
        peer_id,
        PairwiseKeys {
            k_enc: [1; 32],
            k_mic: [2; 32],
        },
    )
    .unwrap();

    assert_eq!(
        mac.queue_unicast(
            local_id,
            &peer_key,
            b"hello",
            &SendOptions::default().no_flood()
        ),
        Err(SendError::PolicyViolation)
    );
}

#[test]
fn licensed_only_mode_rejects_encrypted_group_unicast() {
    let mut mac = make_mac();
    mac.operating_policy_mut().amateur_radio_mode = AmateurRadioMode::LicensedOnly;
    mac.operating_policy_mut().operator_callsign =
        Some(HamAddr::try_from_callsign("KZ2X").unwrap());

    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let peer_key = test_pubkey(0xAB);
    let peer_id = mac.add_peer(peer_key).unwrap();
    let group_key = GroupKey([0x5A; 32]);
    mac.install_pairwise_keys(
        local_id,
        peer_id,
        PairwiseKeys {
            k_enc: [1; 32],
            k_mic: [2; 32],
        },
    )
    .unwrap();
    mac.add_group(group_key).unwrap();

    assert_eq!(
        mac.queue_group_unicast(
            local_id,
            &peer_key,
            &group_key,
            b"hello",
            &SendOptions::default()
        ),
        Err(SendError::PolicyViolation)
    );
}

#[test]
fn licensed_only_mode_allows_unencrypted_group_unicast_with_operator_callsign() {
    let mut mac = make_mac();
    mac.operating_policy_mut().amateur_radio_mode = AmateurRadioMode::LicensedOnly;
    mac.operating_policy_mut().operator_callsign =
        Some(HamAddr::try_from_callsign("KZ2X").unwrap());

    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let peer_key = test_pubkey(0xAB);
    let peer_id = mac.add_peer(peer_key).unwrap();
    let group_key = GroupKey([0x5A; 32]);
    mac.install_pairwise_keys(
        local_id,
        peer_id,
        PairwiseKeys {
            k_enc: [1; 32],
            k_mic: [2; 32],
        },
    )
    .unwrap();
    mac.add_group(group_key).unwrap();

    assert!(
        mac.queue_group_unicast(
            local_id,
            &peer_key,
            &group_key,
            b"hello",
            &SendOptions::default().unencrypted()
        )
        .is_ok()
    );
}

#[test]
fn hybrid_mode_allows_encrypted_unicast_without_operator_callsign() {
    let mut mac = make_mac();
    mac.operating_policy_mut().amateur_radio_mode = AmateurRadioMode::Hybrid;

    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let peer_key = test_pubkey(0xAB);
    let peer_id = mac.add_peer(peer_key).unwrap();
    mac.install_pairwise_keys(
        local_id,
        peer_id,
        PairwiseKeys {
            k_enc: [1; 32],
            k_mic: [2; 32],
        },
    )
    .unwrap();

    assert!(
        mac.queue_unicast(
            local_id,
            &peer_key,
            b"hello",
            &SendOptions::default().no_flood()
        )
        .is_ok()
    );
}

#[test]
fn unlicensed_mode_allows_group_unicast_without_operator_callsign() {
    let mut mac = make_mac();
    mac.operating_policy_mut().amateur_radio_mode = AmateurRadioMode::Unlicensed;

    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let peer_key = test_pubkey(0xAB);
    let peer_id = mac.add_peer(peer_key).unwrap();
    let group_key = GroupKey([0x5A; 32]);
    mac.install_pairwise_keys(
        local_id,
        peer_id,
        PairwiseKeys {
            k_enc: [1; 32],
            k_mic: [2; 32],
        },
    )
    .unwrap();
    mac.add_group(group_key).unwrap();

    assert!(
        mac.queue_group_unicast(
            local_id,
            &peer_key,
            &group_key,
            b"hello",
            &SendOptions::default()
        )
        .is_ok()
    );
}

#[test]
fn queue_broadcast_injects_operator_callsign_option() {
    let mut mac = make_mac();
    mac.operating_policy_mut().operator_callsign =
        Some(HamAddr::try_from_callsign("KZ2X").unwrap());

    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    mac.queue_broadcast(
        local_id,
        b"hello",
        &SendOptions::default().unencrypted().no_flood(),
    )
    .unwrap();

    let queued = mac.tx_queue_mut().pop_next().unwrap();
    let header = PacketHeader::parse(queued.frame.as_slice()).unwrap();
    let operator = iter_options(queued.frame.as_slice(), header.options_range)
        .find_map(|entry| match entry.unwrap() {
            (number, value) if OptionNumber::from(number) == OptionNumber::OperatorCallsign => {
                Some(value.to_vec())
            }
            _ => None,
        })
        .unwrap();

    assert_eq!(
        operator,
        HamAddr::try_from_callsign("KZ2X")
            .unwrap()
            .as_trimmed_slice()
    );
}

#[test]
fn receive_one_delivers_broadcast_to_all_identities() {
    let mut mac = make_mac();
    let id_a = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let id_b = mac.add_identity(DummyIdentity::new([0x20; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);

    mac.radio_mut()
        .queue_received_broadcast(&remote, &[1, 0x44, 0x55]);

    let mut seen = heapless::Vec::<(LocalIdentityId, PublicKey, heapless::Vec<u8, 8>), 4>::new();
    let handled = block_on(mac.receive_one(|identity, event| {
        if let Some(packet) = received_of_type(&event, PacketType::Broadcast) {
            let mut body = heapless::Vec::new();
            for byte in packet.payload_bytes() {
                body.push(*byte).unwrap();
            }
            seen.push((identity, packet.from_key().unwrap(), body))
                .unwrap();
        }
    }))
    .unwrap();

    assert!(handled);
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0].0, id_a);
    assert_eq!(seen[1].0, id_b);
    assert_eq!(seen[0].1, *remote.public_key());
    assert_eq!(seen[0].2.as_slice(), &[1, 0x44, 0x55]);
}

#[cfg(feature = "software-crypto")]
#[test]
fn receive_one_delivers_broadcast_once_past_ephemeral_identities() {
    let mut mac = make_mac();
    let parent = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let ephemeral = umsh_crypto::software::SoftwareIdentity::from_secret_bytes(&[0x55; 32]);
    mac.register_ephemeral(parent, ephemeral, test_session_peer())
        .unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);

    mac.radio_mut()
        .queue_received_broadcast(&remote, &[1, 0x44, 0x55]);

    let mut seen = heapless::Vec::<LocalIdentityId, 4>::new();
    let handled = block_on(mac.receive_one(|identity, event| {
        if received_of_type(&event, PacketType::Broadcast).is_some() {
            seen.push(identity).unwrap();
        }
    }))
    .unwrap();

    assert!(handled);
    assert_eq!(seen.as_slice(), &[parent]);
}

#[test]
fn receive_one_drops_broadcast_with_incompatible_payload_type() {
    let mut mac = make_mac();
    let _id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);

    mac.radio_mut()
        .queue_received_broadcast(&remote, &[3, b'h', b'i']);

    let mut seen = false;
    let handled = block_on(mac.receive_one(|_, event| {
        if is_received_type(&event, PacketType::Broadcast) {
            seen = true;
        }
    }))
    .unwrap();

    assert!(!handled);
    assert!(!seen);
}

#[test]
fn receive_one_drops_multicast_with_incompatible_payload_type() {
    let mut mac = make_mac();
    let _id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let group_key = GroupKey([0x5A; 32]);
    let group_hint = mac.crypto().derive_group_hint(&group_key);
    mac.add_group(group_key).unwrap();
    let derived = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };

    mac.radio_mut()
        .queue_received_multicast(&remote, group_hint, &derived, &[5, 0x01]);

    let mut seen = false;
    let handled = block_on(mac.receive_one(|_, event| {
        if is_received_type(&event, PacketType::Multicast) {
            seen = true;
        }
    }))
    .unwrap();

    assert!(!handled);
    assert!(!seen);
}

#[test]
fn group_policy_requires_full_source_for_multicast() {
    let mut mac = make_mac();
    let group_key = GroupKey([0x5A; 32]);
    mac.operating_policy_mut()
        .group_policies
        .push(GroupPolicy {
            group_key,
            require_unencrypted: false,
            require_full_source: true,
            max_flood_hops: None,
        })
        .unwrap();

    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    mac.add_group(group_key).unwrap();

    assert_eq!(
        mac.queue_multicast(
            local_id,
            &group_key,
            b"hello",
            &SendOptions::default().unencrypted()
        ),
        Err(SendError::PolicyViolation)
    );
}

#[test]
fn group_policy_requires_unencrypted_multicast() {
    let mut mac = make_mac();
    let group_key = GroupKey([0x5A; 32]);
    mac.operating_policy_mut()
        .group_policies
        .push(GroupPolicy {
            group_key,
            require_unencrypted: true,
            require_full_source: false,
            max_flood_hops: None,
        })
        .unwrap();

    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    mac.add_group(group_key).unwrap();

    assert_eq!(
        mac.queue_multicast(local_id, &group_key, b"hello", &SendOptions::default()),
        Err(SendError::PolicyViolation)
    );
}

#[test]
fn group_policy_rejects_excess_flood_hops() {
    let mut mac = make_mac();
    let group_key = GroupKey([0x5A; 32]);
    mac.operating_policy_mut()
        .group_policies
        .push(GroupPolicy {
            group_key,
            require_unencrypted: false,
            require_full_source: false,
            max_flood_hops: Some(1),
        })
        .unwrap();

    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    mac.add_group(group_key).unwrap();

    assert_eq!(
        mac.queue_multicast(
            local_id,
            &group_key,
            b"hello",
            &SendOptions::default().with_flood_hops(2).unencrypted()
        ),
        Err(SendError::PolicyViolation)
    );
}

#[test]
fn queue_group_unicast_enqueues_frame_and_pending_ack() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let peer_key = test_pubkey(0xAB);
    let peer_id = mac.add_peer(peer_key).unwrap();
    let group_key = GroupKey([0x5A; 32]);
    mac.install_pairwise_keys(
        local_id,
        peer_id,
        PairwiseKeys {
            k_enc: [1; 32],
            k_mic: [2; 32],
        },
    )
    .unwrap();
    mac.add_group(group_key).unwrap();

    let receipt = mac
        .queue_group_unicast(
            local_id,
            &peer_key,
            &group_key,
            b"hello",
            &SendOptions::default().with_ack_requested(true),
        )
        .unwrap()
        .unwrap();

    assert_eq!(mac.tx_queue().len(), 1);
    let queued = mac.tx_queue_mut().pop_next().unwrap();
    let header = PacketHeader::parse(queued.frame.as_slice()).unwrap();
    assert_eq!(header.fcf.packet_type(), PacketType::GroupUnicastAckReq);
    assert!(
        mac.identity(local_id)
            .unwrap()
            .pending_ack(&receipt)
            .is_some()
    );
}

#[test]
fn queue_multicast_enqueues_frame_for_known_group() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let group_key = GroupKey([0x5A; 32]);
    mac.add_group(group_key).unwrap();

    mac.queue_multicast(local_id, &group_key, b"hello", &SendOptions::default())
        .unwrap();
    assert_eq!(mac.tx_queue().len(), 1);
}

#[test]
fn queue_broadcast_does_not_advance_secure_frame_counter() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let initial_counter = mac.identity(local_id).unwrap().frame_counter();

    mac.queue_broadcast(
        local_id,
        b"hello",
        &SendOptions::default().unencrypted().no_flood(),
    )
    .unwrap();

    assert_eq!(
        mac.identity(local_id).unwrap().frame_counter(),
        initial_counter
    );
}

#[test]
fn first_secure_send_schedules_counter_persist() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let initial_counter = mac.identity(local_id).unwrap().frame_counter();
    let peer_key = test_pubkey(0xAB);
    let peer_id = mac.add_peer(peer_key).unwrap();
    mac.install_pairwise_keys(
        local_id,
        peer_id,
        PairwiseKeys {
            k_enc: [1; 32],
            k_mic: [2; 32],
        },
    )
    .unwrap();

    mac.queue_unicast(
        local_id,
        &peer_key,
        b"hello",
        &SendOptions::default().no_flood(),
    )
    .unwrap();

    let advanced_counter = initial_counter.wrapping_add(1);
    let expected_target = advanced_counter.wrapping_add(128) & !127;

    assert_eq!(
        mac.identity(local_id).unwrap().frame_counter(),
        advanced_counter
    );
    assert_eq!(
        mac.identity(local_id).unwrap().pending_persist_target(),
        Some(expected_target)
    );
}

#[test]
fn counter_persist_threshold_schedules_next_block() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let peer_key = test_pubkey(0xAB);
    let peer_id = mac.add_peer(peer_key).unwrap();
    mac.install_pairwise_keys(
        local_id,
        peer_id,
        PairwiseKeys {
            k_enc: [1; 32],
            k_mic: [2; 32],
        },
    )
    .unwrap();

    let initial_counter = mac.identity(local_id).unwrap().frame_counter();
    mac.queue_unicast(
        local_id,
        &peer_key,
        b"hello",
        &SendOptions::default().no_flood(),
    )
    .unwrap();
    let _ = block_on(mac.service_counter_persistence()).unwrap();

    for _ in 0..99 {
        mac.queue_unicast(
            local_id,
            &peer_key,
            b"hello",
            &SendOptions::default().no_flood(),
        )
        .unwrap();
        let _ = mac.tx_queue_mut().pop_next();
    }

    assert_eq!(
        mac.identity(local_id).unwrap().frame_counter(),
        initial_counter.wrapping_add(100)
    );
    // The renewal extends the reservation past the boundary the first send
    // already committed: one block beyond it, not the committed boundary
    // re-derived.
    assert_eq!(
        mac.identity(local_id).unwrap().pending_persist_target(),
        Some((initial_counter.wrapping_add(100 + 28 + 128)) & !127)
    );
}

#[test]
fn service_counter_persistence_writes_and_clears_pending_targets() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let peer_key = test_pubkey(0xAB);
    let peer_id = mac.add_peer(peer_key).unwrap();
    mac.install_pairwise_keys(
        local_id,
        peer_id,
        PairwiseKeys {
            k_enc: [1; 32],
            k_mic: [2; 32],
        },
    )
    .unwrap();
    mac.queue_unicast(
        local_id,
        &peer_key,
        b"hello",
        &SendOptions::default().no_flood(),
    )
    .unwrap();

    let wrote = block_on(mac.service_counter_persistence()).unwrap();
    let expected_persisted = u32::from_le_bytes([7, 8, 9, 10]).wrapping_add(1 + 128) & !127;

    assert_eq!(wrote, 1);
    assert_eq!(
        mac.identity(local_id).unwrap().pending_persist_target(),
        None
    );
    assert_eq!(
        mac.identity(local_id).unwrap().persisted_counter(),
        expected_persisted
    );
    assert_eq!(mac.counter_store().stored.borrow().len(), 1);
    assert_eq!(mac.counter_store().stored.borrow()[0].1, expected_persisted);
    assert_eq!(mac.counter_store().flushes.get(), 1);
}

#[test]
fn secure_send_continues_after_future_boundary_is_persisted() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let peer_key = test_pubkey(0xAB);
    let peer_id = mac.add_peer(peer_key).unwrap();
    mac.install_pairwise_keys(
        local_id,
        peer_id,
        PairwiseKeys {
            k_enc: [1; 32],
            k_mic: [2; 32],
        },
    )
    .unwrap();

    mac.queue_unicast(
        local_id,
        &peer_key,
        b"hello",
        &SendOptions::default().no_flood(),
    )
    .unwrap();
    let _ = block_on(mac.service_counter_persistence()).unwrap();
    let persisted_boundary = mac.identity(local_id).unwrap().persisted_counter();

    for _ in 0..3 {
        mac.queue_unicast(
            local_id,
            &peer_key,
            b"again",
            &SendOptions::default().no_flood(),
        )
        .unwrap();
    }

    assert!(mac.identity(local_id).unwrap().frame_counter() < persisted_boundary);
}

#[test]
fn load_persisted_counter_aligns_to_block_boundary() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    // Key the store entry by the identity's actual public key—the
    // persistence context—rather than the DummyIdentity seed.
    let context = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .0
        .to_vec();
    mac.counter_store().loaded.borrow_mut().insert(context, 255);

    let loaded = block_on(mac.load_persisted_counter(local_id)).unwrap();

    assert_eq!(loaded, 128);
    assert_eq!(mac.identity(local_id).unwrap().frame_counter(), 128);
    assert_eq!(mac.identity(local_id).unwrap().persisted_counter(), 128);
    assert!(mac.counter_store().stored.borrow().is_empty());
    assert_eq!(mac.counter_store().flushes.get(), 0);
}

#[test]
fn missing_counter_record_keeps_random_nonzero_start_without_writing() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let random_start = u32::from_le_bytes([7, 8, 9, 10]);

    let loaded = block_on(mac.load_persisted_counter(local_id)).unwrap();

    assert_eq!(loaded, random_start);
    assert_ne!(loaded, 0);
    assert!(mac.counter_store().stored.borrow().is_empty());
    assert_eq!(mac.counter_store().flushes.get(), 0);
}

#[test]
fn secure_send_blocks_when_counter_window_exhausted() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    mac.identity_mut(local_id)
        .unwrap()
        .load_persisted_counter(0);
    mac.identity_mut(local_id).unwrap().set_frame_counter(128);
    let peer_key = test_pubkey(0xAB);
    let peer_id = mac.add_peer(peer_key).unwrap();
    mac.install_pairwise_keys(
        local_id,
        peer_id,
        PairwiseKeys {
            k_enc: [1; 32],
            k_mic: [2; 32],
        },
    )
    .unwrap();

    assert_eq!(
        mac.queue_unicast(
            local_id,
            &peer_key,
            b"hello",
            &SendOptions::default().no_flood()
        ),
        Err(SendError::CounterPersistenceLag)
    );
}

/// An identity that starts high in its persist block keeps sending.
///
/// The reservation is renewed from a position within the block, so an
/// identity whose counter starts past that position must still renew it.
/// Missing that renewal is unrecoverable rather than merely late: the gate
/// closes when the live counter reaches the committed boundary, and a
/// blocked send neither advances the counter nor schedules the write that
/// would move the boundary, so nothing left in the system can reopen it.
#[test]
fn secure_send_survives_the_boundary_when_the_counter_starts_late_in_its_block() {
    use crate::coordinator::TX_COUNTER_PERSIST_BLOCK_SIZE;

    // Every block position a random initial counter could land on, not just
    // the handful past the renewal offset that exposed the bug.
    for start in 0..TX_COUNTER_PERSIST_BLOCK_SIZE {
        let mut mac = make_mac();
        let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
        // A fresh identity: nothing persisted yet, random nonzero counter at
        // an arbitrary position inside its persist block.
        mac.identity_mut(local_id)
            .unwrap()
            .load_persisted_counter(1024);
        mac.identity_mut(local_id)
            .unwrap()
            .set_frame_counter(1024 + start);
        let peer_key = test_pubkey(0xAB);
        let peer_id = mac.add_peer(peer_key).unwrap();
        mac.install_pairwise_keys(
            local_id,
            peer_id,
            PairwiseKeys {
                k_enc: [1; 32],
                k_mic: [2; 32],
            },
        )
        .unwrap();

        // The event loop flushes pending boundaries after every wake; a send
        // and a flush in turn is the cadence a running node actually has.
        for send in 0..(3 * TX_COUNTER_PERSIST_BLOCK_SIZE) {
            mac.queue_unicast(
                local_id,
                &peer_key,
                b"hello",
                &SendOptions::default().no_flood(),
            )
            .unwrap_or_else(|error| {
                panic!(
                    "start {start}: send {send} refused with {error:?} at counter {}, \
                     persisted {}, pending {:?}",
                    mac.identity(local_id).unwrap().frame_counter(),
                    mac.identity(local_id).unwrap().persisted_counter(),
                    mac.identity(local_id).unwrap().pending_persist_target(),
                )
            });
            block_on(mac.service_counter_persistence()).unwrap();
            while mac.tx_queue_mut().pop_next().is_some() {}
        }
    }
}

/// A deliberate reboot must persist every RX boundary, however little it
/// advanced. The regular cadence deliberately leaves a few accepted frames
/// in RAM; a device that resets on command inside that window would accept
/// the same command again from the sender's retry—the reboot-on-repeat
/// failure this call exists to prevent.
#[test]
fn persist_all_rx_counters_flushes_baselines_the_cadence_would_not() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let keys = rx_test_peer(&mut mac, local_id, &remote);

    // A handful of accepted frames: short of the interval, so the cadence
    // path sees nothing worth writing.
    for counter in 1..=3 {
        receive_rx_test_unicast(&mut mac, local_id, &remote, &keys, counter);
    }
    assert_eq!(block_on(mac.service_rx_counter_persistence()).unwrap(), 0);

    // The forced flush writes it anyway and settles the bookkeeping.
    assert_eq!(block_on(mac.persist_all_rx_counters()).unwrap(), 1);
    let entry = mac.rx_windows().get(remote.public_key()).unwrap();
    assert_eq!(entry.persisted_rx_counter(), 3);
    assert!(!entry.needs_persist());

    // Nothing new accepted: a second force writes nothing.
    assert_eq!(block_on(mac.persist_all_rx_counters()).unwrap(), 0);
}

/// A boundary restored from storage is a baseline: nothing behind it is
/// accepted, the backward window included.
#[test]
fn restored_rx_boundary_rejects_counters_just_below_it() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_key = *remote.public_key();
    let keys = mac.crypto().derive_pairwise_keys(
        &SharedSecret([0u8; 32]),
        mac.identity(local_id).unwrap().identity().public_key(),
        &peer_key,
    );
    let dst_hint = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();
    mac.counter_store()
        .loaded
        .borrow_mut()
        .insert([b"mac.rx:".as_slice(), &peer_key.0].concat(), 1_000);
    mac.add_peer(peer_key).unwrap();
    assert_eq!(block_on(mac.load_all_persisted_rx_counters()).unwrap(), 1);

    let mut delivered = std::vec::Vec::new();
    for counter in [995u32, 1_001] {
        mac.radio_mut().queue_received_unicast_with_counter(
            &remote,
            &keys,
            &dst_hint,
            &counter.to_be_bytes(),
            false,
            counter,
        );
        let _ = block_on(mac.receive_one(|_, event| {
            if let Some(packet) = received_of_type(&event, PacketType::Unicast) {
                delivered.push(packet.payload_bytes().to_vec());
            }
        }));
    }
    assert_eq!(delivered, [1_001u32.to_be_bytes().to_vec()]);
}

/// The key a peer's receive baseline is stored under.
fn rx_store_key(peer: &PublicKey) -> std::vec::Vec<u8> {
    [b"mac.rx:".as_slice(), &peer.0].concat()
}

/// Register `remote` as a peer, returning the pairwise keys its unicasts
/// to `local_id` are sealed under.
fn rx_test_peer(
    mac: &mut TestMac,
    local_id: LocalIdentityId,
    remote: &DummyIdentity,
) -> PairwiseKeys {
    mac.add_peer(*remote.public_key()).unwrap();
    rx_test_keys(mac, local_id, remote)
}

/// The pairwise keys `remote`'s unicasts to `local_id` are sealed under.
fn rx_test_keys(mac: &TestMac, local_id: LocalIdentityId, remote: &DummyIdentity) -> PairwiseKeys {
    mac.crypto().derive_pairwise_keys(
        &SharedSecret([0u8; 32]),
        mac.identity(local_id).unwrap().identity().public_key(),
        remote.public_key(),
    )
}

/// Receive a unicast from `remote` to `local_id` carrying `counter`.
/// Returns the acceptance it was delivered with, or `None` when it was not
/// delivered.
fn receive_rx_test_unicast(
    mac: &mut TestMac,
    local_id: LocalIdentityId,
    remote: &DummyIdentity,
    keys: &PairwiseKeys,
    counter: u32,
) -> Option<RxAcceptance> {
    let dst_hint = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();
    mac.radio_mut().queue_received_unicast_with_counter(
        remote,
        keys,
        &dst_hint,
        &counter.to_be_bytes(),
        false,
        counter,
    );
    let mut delivered = None;
    let _ = block_on(mac.receive_one(|_, event| {
        if let Some(packet) = received_of_type(&event, PacketType::Unicast) {
            assert_eq!(packet.payload_bytes(), counter.to_be_bytes());
            delivered = Some(packet.acceptance().expect("a unicast is judged"));
        }
    }));
    delivered
}

/// The same MAC after a restart: a fresh coordinator over the counter
/// store's contents.
fn restarted_mac(mac: &TestMac) -> TestMac {
    let restarted = make_mac();
    restarted
        .counter_store()
        .loaded
        .replace(mac.counter_store().loaded.borrow().clone());
    restarted
}

/// Receive baselines are written by accepted frames: a peer with
/// `RX_COUNTER_PERSIST_INTERVAL` frames since its last write is written, one
/// with a frame fewer is not.
#[test]
fn rx_baseline_is_written_after_the_interval_of_accepted_frames() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let keys = rx_test_peer(&mut mac, local_id, &remote);

    let interval = u32::from(crate::RX_COUNTER_PERSIST_INTERVAL);
    assert_eq!(interval, 16);
    for counter in 1..interval {
        assert!(receive_rx_test_unicast(&mut mac, local_id, &remote, &keys, counter).is_some());
    }
    assert_eq!(block_on(mac.service_rx_counter_persistence()).unwrap(), 0);
    assert!(mac.counter_store().stored.borrow().is_empty());

    assert!(receive_rx_test_unicast(&mut mac, local_id, &remote, &keys, interval).is_some());
    assert_eq!(block_on(mac.service_rx_counter_persistence()).unwrap(), 1);
    assert_eq!(
        *mac.counter_store().stored.borrow(),
        [(rx_store_key(remote.public_key()), interval)]
    );
    assert_eq!(block_on(mac.service_rx_counter_persistence()).unwrap(), 0);
}

/// A sender's counter advances across all its destinations, so one frame
/// can move the baseline a long way. That alone is no reason to write.
#[test]
fn a_counter_jump_alone_does_not_write_the_rx_baseline() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let keys = rx_test_peer(&mut mac, local_id, &remote);

    receive_rx_test_unicast(&mut mac, local_id, &remote, &keys, 1).unwrap();
    assert_eq!(
        receive_rx_test_unicast(&mut mac, local_id, &remote, &keys, 1_001),
        Some(RxAcceptance::Advanced)
    );
    assert_eq!(block_on(mac.service_rx_counter_persistence()).unwrap(), 0);
    assert!(mac.counter_store().stored.borrow().is_empty());
}

/// A write that fails is counted and stays due; the next pass writes it.
#[test]
fn failed_rx_baseline_write_is_counted_and_retried() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let keys = rx_test_peer(&mut mac, local_id, &remote);
    for counter in 1..=u32::from(crate::RX_COUNTER_PERSIST_INTERVAL) {
        receive_rx_test_unicast(&mut mac, local_id, &remote, &keys, counter).unwrap();
    }

    mac.counter_store().failing_stores.set(1);
    assert!(block_on(mac.service_rx_counter_persistence()).is_err());
    assert_eq!(mac.counters().rx_counter_persist_failures, 1);
    assert!(
        mac.rx_windows()
            .get(remote.public_key())
            .unwrap()
            .needs_persist()
    );

    assert_eq!(block_on(mac.service_rx_counter_persistence()).unwrap(), 1);
    assert_eq!(mac.counters().rx_counter_persist_failures, 1);
    assert_eq!(
        mac.counter_store()
            .loaded
            .borrow()
            .get(&rx_store_key(remote.public_key())),
        Some(&16)
    );
}

/// A restart before the scheduled write comes back at the last baseline
/// written. The frames accepted since are accepted once more, and nothing
/// at or behind that baseline is.
#[test]
fn restart_before_the_scheduled_write_restores_the_last_written_baseline() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let keys = rx_test_peer(&mut mac, local_id, &remote);
    for counter in 1..=16 {
        receive_rx_test_unicast(&mut mac, local_id, &remote, &keys, counter).unwrap();
    }
    assert_eq!(block_on(mac.service_rx_counter_persistence()).unwrap(), 1);
    for counter in 17..=20 {
        receive_rx_test_unicast(&mut mac, local_id, &remote, &keys, counter).unwrap();
    }
    assert_eq!(block_on(mac.service_rx_counter_persistence()).unwrap(), 0);

    let mut mac = restarted_mac(&mac);
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let keys = rx_test_peer(&mut mac, local_id, &remote);
    for counter in [16, 10] {
        assert_eq!(
            receive_rx_test_unicast(&mut mac, local_id, &remote, &keys, counter),
            None
        );
    }
    // The restored baseline is established: the next frame advances it.
    assert_eq!(
        receive_rx_test_unicast(&mut mac, local_id, &remote, &keys, 17),
        Some(RxAcceptance::Advanced)
    );
    for counter in 18..=20 {
        assert!(receive_rx_test_unicast(&mut mac, local_id, &remote, &keys, counter).is_some());
    }
    for counter in 17..=20 {
        assert_eq!(
            receive_rx_test_unicast(&mut mac, local_id, &remote, &keys, counter),
            None
        );
    }
}

/// A peer registered after boot—as mobile-core's `RegisterPeers` does,
/// through `add_peer`, or by auto-registration—gets its stored baseline
/// before its first frame is judged, with no warm-up call.
#[test]
fn peer_registered_after_boot_is_restored_before_its_first_frame() {
    for auto_registered in [false, true] {
        let mut mac = make_mac();
        let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
        let remote = DummyIdentity::new([0xAB; 32]);
        mac.counter_store()
            .loaded
            .borrow_mut()
            .insert(rx_store_key(remote.public_key()), 1_000);
        let keys = if auto_registered {
            mac.set_auto_register_full_key_peers(true);
            rx_test_keys(&mac, local_id, &remote)
        } else {
            rx_test_peer(&mut mac, local_id, &remote)
        };

        assert_eq!(
            receive_rx_test_unicast(&mut mac, local_id, &remote, &keys, 995),
            None,
            "auto-registered: {auto_registered}"
        );
        assert!(
            mac.peer_registry()
                .lookup_by_key(remote.public_key())
                .is_some()
        );
        assert_eq!(
            receive_rx_test_unicast(&mut mac, local_id, &remote, &keys, 1_001),
            Some(RxAcceptance::Advanced),
            "auto-registered: {auto_registered}"
        );
    }
}

/// A baseline that cannot be read drops the frame and is counted, and
/// nothing else: the next frame reads it again.
#[test]
fn unreadable_rx_baseline_drops_the_frame_and_retries() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    mac.counter_store()
        .loaded
        .borrow_mut()
        .insert(rx_store_key(remote.public_key()), 1_000);
    let keys = rx_test_peer(&mut mac, local_id, &remote);

    mac.counter_store().failing_loads.set(1);
    assert_eq!(
        receive_rx_test_unicast(&mut mac, local_id, &remote, &keys, 1_001),
        None
    );
    assert_eq!(mac.counters().rx_counter_restore_failures, 1);
    assert!(
        !mac.rx_windows()
            .get(remote.public_key())
            .unwrap()
            .is_restored()
    );
    assert_eq!(
        receive_rx_test_unicast(&mut mac, local_id, &remote, &keys, 999),
        None
    );
    assert_eq!(
        receive_rx_test_unicast(&mut mac, local_id, &remote, &keys, 1_001),
        Some(RxAcceptance::Advanced)
    );
}

/// A forged unicast naming a stranger registers nothing, and when a real
/// frame does, the stranger's window comes along: what it had accepted is
/// still spent.
#[test]
fn forged_unicast_leaves_the_stranger_window_alone() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_key = *remote.public_key();
    mac.set_auto_register_full_key_peers(true);
    let now_ms = mac.clock().now_ms();
    mac.rx_windows_mut()
        .get_or_insert_stranger(peer_key, now_ms)
        .unwrap()
        .accept(100, &[0x5A; 16], now_ms);

    let forged = PairwiseKeys {
        k_enc: [0xEE; 32],
        k_mic: [0xEF; 32],
    };
    assert_eq!(
        receive_rx_test_unicast(&mut mac, local_id, &remote, &forged, 100),
        None
    );
    assert!(mac.peer_registry().lookup_by_key(&peer_key).is_none());
    assert!(!mac.rx_windows().is_registered(&peer_key));

    let keys = rx_test_keys(&mac, local_id, &remote);
    assert_eq!(
        receive_rx_test_unicast(&mut mac, local_id, &remote, &keys, 100),
        None
    );
    assert!(mac.peer_registry().lookup_by_key(&peer_key).is_some());
    assert!(mac.rx_windows().is_registered(&peer_key));
    assert_eq!(
        receive_rx_test_unicast(&mut mac, local_id, &remote, &keys, 101),
        Some(RxAcceptance::Advanced)
    );
}

/// Registering a stranger merges the stored baseline into its live window
/// rather than picking one of the two.
#[test]
fn promotion_merges_the_stored_baseline_as_a_floor() {
    // (stored, probe, delivered, baseline after the probe)
    for (stored, probe, delivered, baseline) in [
        // 109 is unspent in the live window, but storage rules it out.
        (109, 109, false, 110),
        // The live window's slots above the floor stay open.
        (105, 109, true, 110),
        // A stored baseline ahead of the live one replaces it.
        (120, 119, false, 120),
    ] {
        let mut mac = make_mac();
        let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
        let remote = DummyIdentity::new([0xAB; 32]);
        let peer_key = *remote.public_key();
        let now_ms = mac.clock().now_ms();
        let window = mac
            .rx_windows_mut()
            .get_or_insert_stranger(peer_key, now_ms)
            .unwrap();
        window.accept(108, &[1; 16], now_ms);
        window.accept(110, &[2; 16], now_ms);
        mac.counter_store()
            .loaded
            .borrow_mut()
            .insert(rx_store_key(&peer_key), stored);
        let keys = rx_test_peer(&mut mac, local_id, &remote);

        assert_eq!(
            receive_rx_test_unicast(&mut mac, local_id, &remote, &keys, probe).is_some(),
            delivered,
            "stored {stored}"
        );
        assert_eq!(
            mac.rx_windows()
                .get(&peer_key)
                .unwrap()
                .replay_window
                .last_accepted,
            baseline,
            "stored {stored}"
        );
        assert_eq!(
            receive_rx_test_unicast(&mut mac, local_id, &remote, &keys, baseline + 1),
            Some(RxAcceptance::Advanced),
            "stored {stored}"
        );
    }
}

/// Two local identities hearing one peer share its window, so the store
/// holds one baseline for it: the highest.
#[test]
fn two_local_identities_share_one_rx_baseline() {
    let mut mac = make_mac();
    let first = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let second = mac.add_identity(DummyIdentity::new([0x20; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let first_keys = rx_test_peer(&mut mac, first, &remote);
    let second_keys = rx_test_keys(&mac, second, &remote);

    for counter in 1..=8 {
        receive_rx_test_unicast(&mut mac, first, &remote, &first_keys, counter).unwrap();
    }
    for counter in 9..=12 {
        receive_rx_test_unicast(&mut mac, second, &remote, &second_keys, counter).unwrap();
    }
    // Spent for both identities, whichever one took it.
    assert_eq!(
        receive_rx_test_unicast(&mut mac, first, &remote, &first_keys, 12),
        None
    );
    for counter in 13..=16 {
        receive_rx_test_unicast(&mut mac, first, &remote, &first_keys, counter).unwrap();
    }
    assert_eq!(block_on(mac.service_rx_counter_persistence()).unwrap(), 1);
    assert_eq!(block_on(mac.persist_all_rx_counters()).unwrap(), 0);
    assert_eq!(
        *mac.counter_store().stored.borrow(),
        [(rx_store_key(remote.public_key()), 16)]
    );
}

/// A counter further ahead than the forward window is not accepted at
/// face value. The peer is probed for its counter instead.
#[test]
fn counter_past_the_forward_window_is_probed_not_delivered() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_id = mac.add_peer(*remote.public_key()).unwrap();
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    mac.install_pairwise_keys(local_id, peer_id, keys.clone())
        .unwrap();
    let dst_hint = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();

    let mut delivered = std::vec::Vec::new();
    for counter in [10, 10 + umsh_crypto::replay::REPLAY_FORWARD_WINDOW + 1] {
        mac.radio_mut().queue_received_unicast_with_counter(
            &remote,
            &keys,
            &dst_hint,
            &counter.to_be_bytes(),
            false,
            counter,
        );
        let _ = block_on(mac.receive_one(|_, event| {
            if let Some(packet) = received_of_type(&event, PacketType::Unicast) {
                delivered.push(packet.payload_bytes().to_vec());
            }
        }));
    }
    assert_eq!(delivered, [10u32.to_be_bytes().to_vec()]);
    let probe = mac
        .tx_queue_mut()
        .pop_next()
        .expect("an out-of-window counter should be probed");
    assert!(matches!(
        decrypt_unicast_payload(probe.frame.as_slice(), &keys).as_slice(),
        [payload_type, 4, ..] if *payload_type == PayloadType::MacCommand as u8
    ));
}

#[test]
fn drain_tx_queue_transmits_all_queued_frames_in_priority_order() {
    let mut mac = make_mac();
    mac.tx_queue_mut()
        .enqueue(TxPriority::Application, b"app", None, None)
        .unwrap();
    mac.tx_queue_mut()
        .enqueue(TxPriority::Retry, b"retry", Some(SendReceipt(7)), None)
        .unwrap();
    mac.tx_queue_mut()
        .enqueue(TxPriority::ImmediateAck, b"ack", None, None)
        .unwrap();

    block_on(mac.drain_tx_queue(&mut |_, _| {})).unwrap();

    assert!(mac.tx_queue().is_empty());
    let sent = &mac.radio().transmitted;
    assert_eq!(sent.len(), 3);
    assert_eq!(sent[0].as_slice(), b"ack");
    assert_eq!(sent[1].as_slice(), b"retry");
    assert_eq!(sent[2].as_slice(), b"app");
    // An ack put straight in the queue answers no reception, so it holds
    // no immediate slot and senses the channel like the rest.
    assert_eq!(mac.radio().cad_calls, 3);
}

#[test]
fn transmit_next_requeues_non_immediate_frame_when_cad_detects_activity() {
    let mut mac = make_mac();
    mac.radio_mut().cad_responses.push_back(true).unwrap();
    mac.tx_queue_mut()
        .enqueue(TxPriority::Application, b"app", Some(SendReceipt(3)), None)
        .unwrap();

    let receipt = block_on(mac.transmit_next(&mut |_, _| {})).unwrap();

    assert_eq!(receipt, None);
    assert!(mac.radio().transmitted.is_empty());
    assert_eq!(mac.radio().cad_calls, 1);
    assert_eq!(mac.tx_queue().len(), 1);
    let queued = mac.tx_queue_mut().pop_next().unwrap();
    assert_eq!(queued.priority, TxPriority::Application);
    assert_eq!(queued.receipt, Some(SendReceipt(3)));
    assert_eq!(queued.frame.as_slice(), b"app");
    assert_eq!(queued.cad_attempts, 1);
    // Backoff is uniform over [T_frame/40, T_frame/4]—long enough for a frame
    // already on the air to finish, short enough that sixteen attempts stay
    // inside the sender's patience (channel-access.md § Backoff Procedure).
    let t_frame_ms = u64::from(mac.radio().t_frame_ms());
    let now_ms = mac.clock().now_ms();
    assert!(queued.not_before_ms >= now_ms + t_frame_ms / 40);
    assert!(queued.not_before_ms <= now_ms + t_frame_ms / 4);
}

#[test]
fn transmit_next_waits_for_backoff_deadline_before_retrying_cad() {
    let mut mac = make_mac();
    mac.radio_mut().cad_responses.push_back(true).unwrap();
    mac.radio_mut().cad_responses.push_back(false).unwrap();
    mac.tx_queue_mut()
        .enqueue(TxPriority::Application, b"app", Some(SendReceipt(3)), None)
        .unwrap();

    assert_eq!(block_on(mac.transmit_next(&mut |_, _| {})).unwrap(), None);
    assert_eq!(mac.radio().cad_calls, 1);

    assert_eq!(block_on(mac.transmit_next(&mut |_, _| {})).unwrap(), None);
    assert_eq!(mac.radio().cad_calls, 1);
    assert!(mac.radio().transmitted.is_empty());

    mac.clock().advance_ms(1_000);
    assert_eq!(
        block_on(mac.transmit_next(&mut |_, _| {})).unwrap(),
        Some(SendReceipt(3))
    );
    assert_eq!(mac.radio().cad_calls, 2);
    assert_eq!(mac.radio().transmitted.len(), 1);
}

#[test]
fn transmit_next_drops_frame_after_sixteen_busy_cad_attempts() {
    let mut mac = make_mac();
    for _ in 0..crate::MAX_CAD_ATTEMPTS {
        mac.radio_mut().cad_responses.push_back(true).unwrap();
    }
    mac.tx_queue_mut()
        .enqueue(
            TxPriority::Application,
            b"app",
            Some(SendReceipt(3)),
            Some(LocalIdentityId(0)),
        )
        .unwrap();

    let mut abandoned = std::vec::Vec::new();
    for _ in 0..crate::MAX_CAD_ATTEMPTS {
        let _ = block_on(mac.transmit_next(&mut |id, event| {
            if let crate::MacEventRef::TxAbandoned {
                identity_id,
                receipt,
                reason,
            } = event
            {
                abandoned.push((id, identity_id, receipt, reason));
            }
        }))
        .unwrap();
        mac.clock().advance_ms(1_000);
    }

    assert!(mac.tx_queue().is_empty());
    assert_eq!(mac.radio().cad_calls, crate::MAX_CAD_ATTEMPTS as u32);
    assert!(mac.radio().transmitted.is_empty());
    // The drop is accounted: exactly one TxAbandoned, on the final attempt.
    assert_eq!(
        abandoned.as_slice(),
        &[(
            LocalIdentityId(0),
            LocalIdentityId(0),
            Some(SendReceipt(3)),
            crate::TxAbandonReason::ChannelBusy
        )]
    );
}

/// A duty-cycle refusal is backed off from like a busy channel, and a
/// frame it held back at any attempt is given up as duty-limited.
#[test]
fn transmit_next_backs_off_from_duty_limit_and_names_it_on_abandon() {
    let mut mac = make_mac();
    mac.radio_mut().duty_refusals = 1;
    for _ in 1..crate::MAX_CAD_ATTEMPTS {
        mac.radio_mut().cad_responses.push_back(true).unwrap();
    }
    mac.tx_queue_mut()
        .enqueue(
            TxPriority::Application,
            b"app",
            Some(SendReceipt(3)),
            Some(LocalIdentityId(0)),
        )
        .unwrap();

    let mut reasons = std::vec::Vec::new();
    let _ = block_on(mac.transmit_next(&mut |_, event| {
        if let crate::MacEventRef::TxAbandoned { reason, .. } = event {
            reasons.push(reason);
        }
    }))
    .unwrap();
    // Refused before channel-activity detection, but kept for another
    // attempt after a backoff.
    assert_eq!(mac.tx_queue().len(), 1);
    assert!(reasons.is_empty());
    assert_eq!(mac.radio().cad_calls, 0);

    for _ in 1..crate::MAX_CAD_ATTEMPTS {
        mac.clock().advance_ms(1_000);
        let _ = block_on(mac.transmit_next(&mut |_, event| {
            if let crate::MacEventRef::TxAbandoned { reason, .. } = event {
                reasons.push(reason);
            }
        }))
        .unwrap();
    }

    assert!(mac.tx_queue().is_empty());
    assert!(mac.radio().transmitted.is_empty());
    assert_eq!(
        mac.radio().cad_calls,
        u32::from(crate::MAX_CAD_ATTEMPTS - 1)
    );
    assert_eq!(reasons.as_slice(), &[crate::TxAbandonReason::DutyLimit]);
}

/// A radio fault drops the frame at once, with the same accounting as an
/// exhausted busy channel, and leaves the coordinator running: the next
/// frame goes out as if nothing had happened.
#[test]
fn transmit_next_drops_frame_on_radio_fault_and_keeps_going() {
    let mut mac = make_mac();
    mac.radio_mut().tx_faults = 1;
    mac.tx_queue_mut()
        .enqueue(
            TxPriority::Application,
            b"app",
            Some(SendReceipt(3)),
            Some(LocalIdentityId(0)),
        )
        .unwrap();

    let mut abandoned = std::vec::Vec::new();
    let sent = block_on(mac.transmit_next(&mut |id, event| {
        if let crate::MacEventRef::TxAbandoned {
            identity_id,
            receipt,
            reason,
        } = event
        {
            abandoned.push((id, identity_id, receipt, reason));
        }
    }));

    assert_eq!(sent, Ok(None));
    assert!(mac.tx_queue().is_empty());
    assert_eq!(mac.counters().tx_abandoned, 1);
    assert_eq!(
        abandoned.as_slice(),
        &[(
            LocalIdentityId(0),
            LocalIdentityId(0),
            Some(SendReceipt(3)),
            crate::TxAbandonReason::RadioFault
        )]
    );

    mac.tx_queue_mut()
        .enqueue(TxPriority::Application, b"next", None, None)
        .unwrap();
    block_on(mac.drain_tx_queue(&mut |_, _| {})).unwrap();
    assert_eq!(mac.radio().transmitted.len(), 1);
    assert_eq!(mac.counters().tx_frames, 1);
}

#[test]
fn transmit_next_drops_identityless_frame_without_event_after_cad_exhaustion() {
    let mut mac = make_mac();
    for _ in 0..crate::MAX_CAD_ATTEMPTS {
        mac.radio_mut().cad_responses.push_back(true).unwrap();
    }
    // No identity: a forwarded frame. Best-effort, dropped silently.
    mac.tx_queue_mut()
        .enqueue(TxPriority::Forward, b"fwd", None, None)
        .unwrap();

    let mut events = 0usize;
    for _ in 0..crate::MAX_CAD_ATTEMPTS {
        let _ = block_on(mac.transmit_next(&mut |_, _| events += 1)).unwrap();
        mac.clock().advance_ms(1_000);
    }

    assert!(mac.tx_queue().is_empty());
    assert!(mac.radio().transmitted.is_empty());
    assert_eq!(events, 0);
}

/// Only the reply holding the immediate slot skips channel sensing; an ack
/// that answers no reception just now is sensed like any frame.
#[test]
fn transmit_next_senses_an_immediate_ack_outside_the_slot() {
    let mut mac = make_mac();
    mac.radio_mut().cad_responses.push_back(true).unwrap();
    mac.tx_queue_mut()
        .enqueue(TxPriority::ImmediateAck, b"ack", None, None)
        .unwrap();

    let receipt = block_on(mac.transmit_next(&mut |_, _| {})).unwrap();

    assert_eq!(receipt, None);
    assert_eq!(mac.radio().cad_calls, 1);
    assert!(mac.radio().transmitted.is_empty());
    assert_eq!(mac.tx_queue().len(), 1);
}

#[test]
fn queue_mac_ack_builds_immediate_ack_frame() {
    let mut mac = make_mac();
    let ack_trailer = [0xA5; 8];

    mac.queue_mac_ack(ack_trailer).unwrap();

    let queued = mac.tx_queue_mut().pop_next().unwrap();
    assert_eq!(queued.priority, TxPriority::ImmediateAck);
    let header = PacketHeader::parse(queued.frame.as_slice()).unwrap();
    assert_eq!(header.fcf.packet_type(), PacketType::MacAck);
    assert_eq!(&queued.frame.as_slice()[header.mic_range], &ack_trailer);
}

#[test]
fn queue_mac_ack_for_peer_uses_cached_source_route_when_present() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let peer_key = test_pubkey(0xAB);
    let peer_id = mac.add_peer(peer_key).unwrap();
    mac.peer_registry_mut().update_route(
        peer_id,
        CachedRoute::Source(
            heapless::Vec::from_slice(&[RepeaterHint([0x01, 0x02]), RepeaterHint([0x03, 0x04])])
                .unwrap(),
        ),
    );

    mac.queue_mac_ack_for_peer(local_id, peer_id, [0xA5; 8], false)
        .unwrap();

    let queued = mac.tx_queue_mut().pop_next().unwrap();
    let header = PacketHeader::parse(queued.frame.as_slice()).unwrap();
    assert_eq!(header.fcf.packet_type(), PacketType::MacAck);
    let options =
        ParsedOptions::extract(queued.frame.as_slice(), header.options_range.clone()).unwrap();
    let route = options
        .source_route
        .expect("mac ack should carry a source route");
    assert_eq!(queued.frame[route].len(), 4);
}

/// An ack along a flood distance floods that far, but lists none of the
/// regions the distance was learned with (UEP-0016 § Routing
/// Acknowledgments).
#[test]
fn queue_mac_ack_for_peer_floods_a_cached_distance_without_its_regions() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let peer_key = test_pubkey(0xAB);
    let peer_id = mac.add_peer(peer_key).unwrap();
    mac.peer_registry_mut().update_route(
        peer_id,
        CachedRoute::Flood {
            flood_hops: 2,
            regions: umsh_core::RegionList::from_slice(&[[0x31, 0xD9], [0x78, 0x53]]).unwrap(),
        },
    );

    mac.queue_mac_ack_for_peer(local_id, peer_id, [0xA5; 8], false)
        .unwrap();

    let queued = mac.tx_queue_mut().pop_next().unwrap();
    let header = PacketHeader::parse(queued.frame.as_slice()).unwrap();
    assert_eq!(header.fcf.packet_type(), PacketType::MacAck);
    assert_eq!(header.flood_hops, Some(FloodHops::new(3, 0).unwrap()));
    let options =
        ParsedOptions::extract(queued.frame.as_slice(), header.options_range.clone()).unwrap();
    assert_eq!(options.region, None);
}

/// A routed ack is a repeat-confirmed send: silence where the repeat
/// should be retries it, and the repeat—whenever it arrives—finishes
/// the entry and withdraws any retry still queued.
#[test]
fn routed_mac_ack_retries_until_its_repeat_is_heard() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let peer_key = test_pubkey(0xAB);
    let peer_id = mac.add_peer(peer_key).unwrap();
    mac.peer_registry_mut().update_route(
        peer_id,
        CachedRoute::Source(heapless::Vec::from_slice(&[RepeaterHint([0x01, 0x02])]).unwrap()),
    );

    mac.queue_mac_ack_for_peer(local_id, peer_id, [0xA5; 8], false)
        .unwrap();

    // The real transmit path arms the confirmation wait.
    block_on(mac.poll_cycle(|_, _| {})).unwrap();
    assert_eq!(mac.radio().transmitted.len(), 1);
    let (receipt, pending) = mac
        .identity(local_id)
        .unwrap()
        .pending_acks()
        .next()
        .expect("routed ack is tracked");
    let receipt = *receipt;
    assert!(!pending.expects_ack());
    assert!(matches!(
        pending.state,
        AckState::AwaitingConfirmation { .. }
    ));
    let ack_frame: std::vec::Vec<u8> = pending.resend.frame.to_vec();

    // Nothing repeats it: past the confirmation window (but short of the
    // ladder's terminal deadline) the identical frame is retransmitted.
    mac.clock().advance_ms(500);
    mac.service_pending_ack_timeouts(|_, _| {});
    let retry = mac.tx_queue_mut().pop_next().unwrap();
    assert_eq!(retry.priority, TxPriority::Retry);
    assert_eq!(retry.receipt, Some(receipt));
    assert_eq!(retry.frame.as_slice(), ack_frame.as_slice());

    // Requeue the retry, then overhear the repeater carrying the ack
    // onward (route consumed): the entry completes and the queued retry
    // is withdrawn.
    mac.tx_queue_mut()
        .enqueue(
            TxPriority::Retry,
            retry.frame.as_slice(),
            Some(receipt),
            Some(local_id),
        )
        .unwrap();
    let mut buf = [0u8; 64];
    let forwarded = PacketBuilder::new(&mut buf)
        .mac_ack([0xA5; 8])
        .build()
        .unwrap();
    mac.radio_mut().queue_received_frame(forwarded);
    let _ = block_on(mac.receive_one(|_, _| {})).unwrap();

    assert!(
        mac.identity(local_id)
            .unwrap()
            .pending_acks()
            .next()
            .is_none(),
        "the overheard repeat finishes the repeat-only ack"
    );
    assert!(
        mac.tx_queue_mut().pop_next().is_none(),
        "the queued retry is withdrawn with it"
    );
}

/// A routed ack gets one retry, not the full ladder. A repeater that carried
/// the first copy suppresses every identical one inside its ack
/// duplicate-cache lifetime, so a retry past the first cannot be confirmed.
#[test]
fn routed_mac_ack_retries_once_then_goes_quiet() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let peer_key = test_pubkey(0xAB);
    let peer_id = mac.add_peer(peer_key).unwrap();
    mac.peer_registry_mut().update_route(
        peer_id,
        CachedRoute::Source(heapless::Vec::from_slice(&[RepeaterHint([0x01, 0x02])]).unwrap()),
    );

    mac.queue_mac_ack_for_peer(local_id, peer_id, [0xA5; 8], false)
        .unwrap();
    block_on(mac.transmit_next(&mut |_, _| {})).unwrap();
    assert_eq!(mac.radio().transmitted.len(), 1);
    let receipt = sole_tracked_receipt(&mac, local_id);

    let t_frame = u64::from(mac.radio_mut().t_frame_ms());
    let confirm_deadline_ms = |mac: &TestMac| match mac
        .identity(local_id)
        .unwrap()
        .pending_ack(&receipt)
        .map(|pending| pending.state)
    {
        Some(AckState::AwaitingConfirmation {
            confirm_deadline_ms,
        }) => confirm_deadline_ms,
        other => panic!("expected AwaitingConfirmation, got {other:?}"),
    };

    // The one retry.
    let deadline_ms = confirm_deadline_ms(&mac);
    mac.clock()
        .advance_ms(deadline_ms.saturating_sub(mac.clock().now_ms()));
    mac.service_pending_ack_timeouts(|_, _| {});
    mac.clock().advance_ms(t_frame + 1);
    block_on(mac.transmit_next(&mut |_, _| {})).unwrap();
    assert_eq!(mac.radio().transmitted.len(), 2);

    // Its confirmation window lapses too: nothing further is queued, and
    // the entry ends with the window rather than outliving it.
    let deadline_ms = confirm_deadline_ms(&mac);
    mac.clock()
        .advance_ms(deadline_ms.saturating_sub(mac.clock().now_ms()));
    mac.service_pending_ack_timeouts(|_, _| {});
    assert!(mac.tx_queue_mut().pop_next().is_none(), "no second retry");
    let terminal_ms = mac
        .identity(local_id)
        .unwrap()
        .pending_ack(&receipt)
        .map_or(0, |pending| pending.ack_deadline_ms);
    mac.clock()
        .advance_ms(terminal_ms.saturating_sub(mac.clock().now_ms()));
    mac.service_pending_ack_timeouts(|_, _| {});
    assert!(
        mac.identity(local_id)
            .unwrap()
            .pending_ack(&receipt)
            .is_none()
    );
    assert_eq!(mac.radio().transmitted.len(), 2);
}

/// The ack an untracked path would drop: with no identity to track it,
/// a routed ack still goes out fire-and-forget.
#[test]
fn routed_mac_ack_without_identity_goes_untracked() {
    let mut mac = make_mac();
    let peer_key = test_pubkey(0xAB);
    let peer_id = mac.add_peer(peer_key).unwrap();
    mac.peer_registry_mut().update_route(
        peer_id,
        CachedRoute::Source(heapless::Vec::from_slice(&[RepeaterHint([0x01, 0x02])]).unwrap()),
    );

    mac.queue_mac_ack_for_peer(LocalIdentityId(0), peer_id, [0xA5; 8], false)
        .unwrap();

    let queued = mac.tx_queue_mut().pop_next().unwrap();
    assert_eq!(queued.receipt, None);
}

/// A flood forward waits out its contention delay in the queue. That wait is
/// the forward's alone: a send that is ready now goes ahead of it instead of
/// queuing behind it, and once the forward is all that is left the
/// coordinator sleeps until it is due rather than reporting ready on every
/// poll.
#[test]
fn deferred_forward_does_not_hold_back_ready_traffic() {
    let mut mac = make_mac();
    let forward_due_ms = mac.clock().now_ms() + 5_000;
    mac.tx_queue_mut()
        .enqueue_with_state(
            TxPriority::Forward,
            b"fwd",
            None,
            None,
            forward_due_ms,
            0,
            0,
        )
        .unwrap();
    mac.tx_queue_mut()
        .enqueue(TxPriority::Application, b"app", None, None)
        .unwrap();

    block_on(mac.drain_tx_queue(&mut |_, _| {})).unwrap();

    assert_eq!(mac.radio().transmitted.len(), 1);
    assert_eq!(mac.radio().transmitted[0].as_slice(), b"app");
    assert_eq!(mac.tx_queue().len(), 1, "the forward keeps its place");

    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);
    let mut buf = [0u8; 256];
    assert!(
        mac.poll_wait_for_wake(&mut cx, &mut buf).is_pending(),
        "nothing is transmittable until the forward is due"
    );
    assert_eq!(mac.earliest_deadline_ms(), Some(forward_due_ms));

    mac.clock().advance_ms(5_000);
    assert!(matches!(
        mac.poll_wait_for_wake(&mut cx, &mut buf),
        Poll::Ready(Ok(WakeReason::TimerExpired))
    ));
    block_on(mac.drain_tx_queue(&mut |_, _| {})).unwrap();
    assert_eq!(mac.radio().transmitted.len(), 2);
    assert_eq!(mac.radio().transmitted[1].as_slice(), b"fwd");
}

/// A forward whose delay runs out inside a post-transmit listen window is
/// held, not sent, and holding it must not cost anything: the window's own
/// expiry is the next wake-up, and a poll in between stays pending.
#[test]
fn forward_falling_due_inside_listen_window_does_not_wake_the_coordinator() {
    let (mut mac, local_id, peer_key) = make_sender_mac();
    mac.queue_unicast(
        local_id,
        &peer_key,
        b"hello",
        &SendOptions::default().with_ack_requested(true),
    )
    .unwrap()
    .unwrap();
    let _ = block_on(mac.transmit_next(&mut |_, _| {})).unwrap();
    assert_eq!(mac.radio().transmitted.len(), 1);
    let listen_deadline_ms = mac
        .earliest_deadline_ms()
        .expect("the tracked send opened a listen window");
    assert!(listen_deadline_ms > mac.clock().now_ms());

    let forward_due_ms = mac.clock().now_ms() + 10;
    assert!(forward_due_ms < listen_deadline_ms);
    mac.tx_queue_mut()
        .enqueue_with_state(
            TxPriority::Forward,
            b"fwd",
            None,
            None,
            forward_due_ms,
            0,
            0,
        )
        .unwrap();
    mac.clock().advance_ms(10);

    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);
    let mut buf = [0u8; 256];
    assert!(mac.poll_wait_for_wake(&mut cx, &mut buf).is_pending());
    assert_eq!(mac.earliest_deadline_ms(), Some(listen_deadline_ms));
    block_on(mac.drain_tx_queue(&mut |_, _| {})).unwrap();
    assert_eq!(mac.radio().transmitted.len(), 1, "the forward is held");

    mac.clock()
        .advance_ms(listen_deadline_ms - mac.clock().now_ms());
    assert!(matches!(
        mac.poll_wait_for_wake(&mut cx, &mut buf),
        Poll::Ready(Ok(WakeReason::TimerExpired))
    ));
    block_on(mac.drain_tx_queue(&mut |_, _| {})).unwrap();
    assert_eq!(mac.radio().transmitted.len(), 2);
    assert_eq!(mac.radio().transmitted[1].as_slice(), b"fwd");
}

#[test]
fn queued_mac_ack_transmits_before_application_traffic() {
    let mut mac = make_mac();
    mac.tx_queue_mut()
        .enqueue(TxPriority::Application, b"app", None, None)
        .unwrap();
    mac.queue_mac_ack([0xCC; 8]).unwrap();

    block_on(mac.drain_tx_queue(&mut |_, _| {})).unwrap();

    assert_eq!(mac.radio().transmitted.len(), 2);
    let ack_header = PacketHeader::parse(mac.radio().transmitted[0].as_slice()).unwrap();
    assert_eq!(ack_header.fcf.packet_type(), PacketType::MacAck);
    assert_eq!(mac.radio().transmitted[1].as_slice(), b"app");
}

#[test]
fn receive_one_emits_ack_received_for_matching_mac_ack() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let peer_key = test_pubkey(0xAB);
    let peer_id = mac.add_peer(peer_key).unwrap();
    mac.install_pairwise_keys(
        local_id,
        peer_id,
        PairwiseKeys {
            k_enc: [1; 32],
            k_mic: [2; 32],
        },
    )
    .unwrap();

    let receipt = mac
        .queue_unicast(
            local_id,
            &peer_key,
            b"hello",
            &SendOptions::default().with_ack_requested(true).no_flood(),
        )
        .unwrap()
        .unwrap();
    let ack_tag = mac.ack_trailer_for_test(local_id, &receipt);
    mac.radio_mut().queue_received_mac_ack(ack_tag);

    let mut seen = None;
    let handled = block_on(mac.receive_one(|identity, event| {
        if let MacEventRef::AckReceived { peer, receipt, .. } = event {
            seen = Some((identity, peer, receipt));
        }
    }))
    .unwrap();

    assert!(handled);
    assert_eq!(seen, Some((local_id, peer_key, receipt)));
    assert!(
        mac.identity(local_id)
            .unwrap()
            .pending_ack(&receipt)
            .is_none()
    );
}

#[test]
fn receive_one_ignores_unmatched_mac_ack() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let peer_key = test_pubkey(0xAB);
    let peer_id = mac.add_peer(peer_key).unwrap();
    mac.install_pairwise_keys(
        local_id,
        peer_id,
        PairwiseKeys {
            k_enc: [1; 32],
            k_mic: [2; 32],
        },
    )
    .unwrap();

    let receipt = mac
        .queue_unicast(
            local_id,
            &peer_key,
            b"hello",
            &SendOptions::default().with_ack_requested(true).no_flood(),
        )
        .unwrap()
        .unwrap();
    mac.radio_mut().queue_received_mac_ack([0xEE; 8]);

    let mut seen = false;
    let handled = block_on(mac.receive_one(|_, event| {
        if matches!(event, MacEventRef::AckReceived { .. }) {
            seen = true;
        }
    }))
    .unwrap();

    assert!(!handled);
    assert!(!seen);
    assert!(
        mac.identity(local_id)
            .unwrap()
            .pending_ack(&receipt)
            .is_some()
    );
}

#[test]
fn receive_one_emits_ack_received_for_matching_group_unicast_ack() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let peer_key = test_pubkey(0xAB);
    let peer_id = mac.add_peer(peer_key).unwrap();
    let group_key = GroupKey([0x5A; 32]);
    mac.install_pairwise_keys(
        local_id,
        peer_id,
        PairwiseKeys {
            k_enc: [1; 32],
            k_mic: [2; 32],
        },
    )
    .unwrap();
    mac.add_group(group_key).unwrap();

    let receipt = mac
        .queue_group_unicast(
            local_id,
            &peer_key,
            &group_key,
            b"hello",
            &SendOptions::default().with_ack_requested(true),
        )
        .unwrap()
        .unwrap();
    let ack_tag = mac.ack_trailer_for_test(local_id, &receipt);
    mac.radio_mut().queue_received_mac_ack(ack_tag);

    let mut seen = None;
    let handled = block_on(mac.receive_one(|identity, event| {
        if let MacEventRef::AckReceived { peer, receipt, .. } = event {
            seen = Some((identity, peer, receipt));
        }
    }))
    .unwrap();

    assert!(handled);
    assert_eq!(seen, Some((local_id, peer_key, receipt)));
    assert!(
        mac.identity(local_id)
            .unwrap()
            .pending_ack(&receipt)
            .is_none()
    );
}

/// An administrator and the device it manages, keyed to each other, with
/// one ack-requested request outstanding from the administrator.
fn pending_request_to(
    remote: &DummyIdentity,
    keys: &PairwiseKeys,
) -> (TestMac, LocalIdentityId, SendReceipt, [u8; 8]) {
    pending_send_to(
        remote,
        keys,
        &SendOptions::default().with_ack_requested(true).no_flood(),
    )
}

/// An acknowledged send of `options` to `remote`, under `keys`, waiting on
/// its acknowledgment.
fn pending_send_to(
    remote: &DummyIdentity,
    keys: &PairwiseKeys,
    options: &SendOptions,
) -> (TestMac, LocalIdentityId, SendReceipt, [u8; 8]) {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let peer_id = mac.add_peer(*remote.public_key()).unwrap();
    mac.install_pairwise_keys(local_id, peer_id, keys.clone())
        .unwrap();
    let receipt = mac
        .queue_unicast(local_id, remote.public_key(), b"request", options)
        .unwrap()
        .unwrap();
    let trailer = mac.ack_trailer_for_test(local_id, &receipt);
    (mac, local_id, receipt, trailer)
}

#[test]
fn a_reply_carrying_the_ack_mic_completes_the_request() {
    let remote = DummyIdentity::new([0xAB; 32]);
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    let (mut mac, local_id, receipt, trailer) = pending_request_to(&remote, &keys);
    let dst_hint = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();
    mac.radio_mut().queue_received_reply_acking(
        &remote,
        &keys,
        &dst_hint,
        trailer[..4].try_into().unwrap(),
    );

    let mut acked = None;
    let mut delivered = false;
    block_on(mac.receive_one(|identity, event| match event {
        MacEventRef::AckReceived { peer, receipt, .. } => acked = Some((identity, peer, receipt)),
        MacEventRef::Received(packet) => delivered = packet.payload_bytes() == b"reply",
        _ => {}
    }))
    .unwrap();

    assert_eq!(acked, Some((local_id, *remote.public_key(), receipt)));
    assert!(delivered, "the reply is still delivered as itself");
    assert!(
        mac.identity(local_id)
            .unwrap()
            .pending_ack(&receipt)
            .is_none()
    );

    // The standalone ack, arriving after, finds nothing left to complete.
    mac.radio_mut().queue_received_mac_ack(trailer);
    let mut again = false;
    block_on(mac.receive_one(|_, event| {
        again |= matches!(event, MacEventRef::AckReceived { .. });
    }))
    .unwrap();
    assert!(!again);
}

/// The option names a send; only the peer that send went to can confirm
/// it. Anyone else's packet carrying the same public `ack_mic` completes
/// nothing.
#[test]
fn an_ack_mic_from_another_peer_completes_nothing() {
    let remote = DummyIdentity::new([0xAB; 32]);
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    let (mut mac, local_id, receipt, trailer) = pending_request_to(&remote, &keys);
    let stranger = DummyIdentity::new([0xCD; 32]);
    let stranger_keys = PairwiseKeys {
        k_enc: [3; 32],
        k_mic: [4; 32],
    };
    let stranger_id = mac.add_peer(*stranger.public_key()).unwrap();
    mac.install_pairwise_keys(local_id, stranger_id, stranger_keys.clone())
        .unwrap();
    let dst_hint = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();
    mac.radio_mut().queue_received_reply_acking(
        &stranger,
        &stranger_keys,
        &dst_hint,
        trailer[..4].try_into().unwrap(),
    );

    let mut acked = false;
    block_on(mac.receive_one(|_, event| {
        acked |= matches!(event, MacEventRef::AckReceived { .. });
    }))
    .unwrap();

    assert!(!acked);
    assert!(
        mac.identity(local_id)
            .unwrap()
            .pending_ack(&receipt)
            .is_some()
    );
}

fn ack_mic_option_of(frame: &[u8]) -> Option<Vec<u8>> {
    let header = PacketHeader::parse(frame).unwrap();
    iter_options(frame, header.options_range)
        .map(Result::unwrap)
        .find(|(number, _)| *number == OptionNumber::AckMic.as_u16())
        .map(|(_, value)| value.to_vec())
}

#[test]
fn a_send_with_an_ack_mic_carries_it_unless_it_would_not_fit() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let peer_key = test_pubkey(0xAB);
    let peer_id = mac.add_peer(peer_key).unwrap();
    mac.install_pairwise_keys(
        local_id,
        peer_id,
        PairwiseKeys {
            k_enc: [1; 32],
            k_mic: [2; 32],
        },
    )
    .unwrap();
    let options = SendOptions::default().no_flood();
    let acking = options.clone().with_ack_mic([9, 8, 7, 6]);

    mac.queue_unicast(local_id, &peer_key, b"reply", &acking)
        .unwrap();
    let carried = mac.tx_queue_mut().pop_next().unwrap();
    assert_eq!(
        ack_mic_option_of(carried.frame.as_slice()),
        Some(vec![9, 8, 7, 6])
    );

    // Among the options a flooded, traced reply carries, in order.
    mac.queue_unicast(
        local_id,
        &peer_key,
        b"reply",
        &SendOptions::default()
            .with_trace()
            .with_regions(umsh_core::RegionList::one([0x78, 0x53]))
            .with_ack_mic([9, 8, 7, 6]),
    )
    .unwrap();
    let traced = mac.tx_queue_mut().pop_next().unwrap();
    assert_eq!(
        ack_mic_option_of(traced.frame.as_slice()),
        Some(vec![9, 8, 7, 6])
    );

    // A payload that exactly fills the frame without the option leaves no
    // room for it, and the reply goes out without.
    mac.queue_unicast(local_id, &peer_key, b"x", &options)
        .unwrap();
    let overhead = mac.tx_queue_mut().pop_next().unwrap().frame.len() - 1;
    let full = vec![0x55; 255 - overhead];
    mac.queue_unicast(local_id, &peer_key, &full, &acking)
        .unwrap();
    let sent = mac.tx_queue_mut().pop_next().unwrap();
    assert_eq!(sent.frame.len(), 255);
    assert_eq!(ack_mic_option_of(sent.frame.as_slice()), None);
}

#[test]
fn ack_mic_names_only_a_packet_that_asked_for_an_ack() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_id = mac.add_peer(*remote.public_key()).unwrap();
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    mac.install_pairwise_keys(local_id, peer_id, keys.clone())
        .unwrap();
    let dst_hint = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();

    for ack_requested in [true, false] {
        mac.radio_mut().queue_received_unicast_with_counter(
            &remote,
            &keys,
            &dst_hint,
            b"hello",
            ack_requested,
            if ack_requested { 10 } else { 11 },
        );
        let mut seen = None;
        block_on(mac.receive_one(|_, event| {
            if let MacEventRef::Received(packet) = event {
                seen = Some((packet.ack_mic(), packet.mic()[..4].to_vec()));
            }
        }))
        .unwrap();
        let (ack_mic, mic_prefix) = seen.expect("delivered");
        if ack_requested {
            assert_eq!(ack_mic.map(|m| m.to_vec()), Some(mic_prefix));
            // The MAC's own standalone ack names the same packet.
            let queued = mac.tx_queue_mut().pop_next().unwrap();
            let header = PacketHeader::parse(queued.frame.as_slice()).unwrap();
            assert_eq!(
                &queued.frame.as_slice()[header.mic_range][..4],
                &ack_mic.unwrap()
            );
        } else {
            assert_eq!(ack_mic, None);
        }
    }
}

#[test]
fn receive_one_delivers_unicast_and_queues_immediate_ack() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_key = *remote.public_key();
    let peer_id = mac.add_peer(peer_key).unwrap();
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    mac.install_pairwise_keys(local_id, peer_id, keys.clone())
        .unwrap();
    let dst_hint = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();

    mac.radio_mut()
        .queue_received_unicast(&remote, &keys, &dst_hint, b"hello", true);

    let mut seen = None;
    let handled = block_on(mac.receive_one(|identity, event| {
        if let Some(packet) = received_of_type(&event, PacketType::Unicast) {
            seen = Some((
                identity,
                packet.from_key().unwrap(),
                packet.payload_bytes().to_vec(),
                packet.ack_requested(),
            ));
        }
    }))
    .unwrap();

    assert!(handled);
    assert_eq!(seen, Some((local_id, peer_key, b"hello".to_vec(), true)));
    let queued = mac.tx_queue_mut().pop_next().unwrap();
    assert_eq!(queued.priority, TxPriority::ImmediateAck);
    let header = PacketHeader::parse(queued.frame.as_slice()).unwrap();
    assert_eq!(header.fcf.packet_type(), PacketType::MacAck);
    assert_eq!(header.mic_range.len(), 8);
}

#[test]
fn an_identitys_power_carries_its_sends_and_its_acks() {
    let mut mac = make_mac();
    let quiet = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let loud = mac.add_identity(DummyIdentity::new([0x20; 32])).unwrap();
    mac.identity_mut(quiet).unwrap().set_tx_power_dbm(Some(-9));
    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_key = *remote.public_key();
    let peer_id = mac.add_peer(peer_key).unwrap();
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    for id in [quiet, loud] {
        mac.install_pairwise_keys(id, peer_id, keys.clone())
            .unwrap();
    }

    // One sender, one counter sequence, whichever identity it addresses.
    for (counter, id) in [(1, quiet), (2, loud)] {
        block_on(mac.send_unicast(id, &peer_key, b"payload", &SendOptions::default())).unwrap();
        let dst_hint = mac.identity(id).unwrap().identity().public_key().hint();
        mac.radio_mut().queue_received_unicast_with_counter(
            &remote, &keys, &dst_hint, b"hello", true, counter,
        );
        assert!(block_on(mac.receive_one(|_, _| {})).unwrap());
        while !mac.tx_queue().is_empty() {
            block_on(mac.transmit_next(&mut |_, _| {})).unwrap();
        }
    }

    let sent: Vec<_> = mac
        .radio()
        .transmitted
        .iter()
        .map(|frame| {
            PacketHeader::parse(frame.as_slice())
                .unwrap()
                .fcf
                .packet_type()
        })
        .zip(mac.radio().transmitted_power.iter().copied())
        .collect();
    assert_eq!(
        sent,
        [
            (PacketType::MacAck, Some(-9)),
            (PacketType::Unicast, Some(-9)),
            (PacketType::MacAck, None),
            (PacketType::Unicast, None),
        ]
    );
}

#[test]
fn a_send_and_its_retries_go_out_at_the_power_it_asked_for() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let peer_key = test_pubkey(0xAB);
    let peer_id = mac.add_peer(peer_key).unwrap();
    mac.install_pairwise_keys(
        local_id,
        peer_id,
        PairwiseKeys {
            k_enc: [1; 32],
            k_mic: [2; 32],
        },
    )
    .unwrap();
    mac.identity_mut(local_id)
        .unwrap()
        .set_tx_power_dbm(Some(20));
    let route = [RepeaterHint([1, 2])];
    let options = SendOptions::default()
        .with_ack_requested(true)
        .with_power_dbm(Some(-4))
        .try_with_source_route(&route)
        .unwrap();
    let receipt = mac
        .queue_unicast(local_id, &peer_key, b"hello", &options)
        .unwrap()
        .unwrap();
    block_on(mac.transmit_next(&mut |_, _| {})).unwrap();
    assert_eq!(mac.radio().transmitted_power.as_slice(), &[Some(-4)]);

    // Nothing confirms it, so it is sent again.
    let pending = mac
        .identity_mut(local_id)
        .unwrap()
        .pending_ack_mut(&receipt)
        .unwrap();
    pending.ack_deadline_ms = u64::MAX;
    pending.state = AckState::AwaitingConfirmation {
        confirm_deadline_ms: 0,
    };
    mac.service_pending_ack_timeouts(|_, _| {});
    mac.clock().advance_ms(10_000);
    block_on(mac.transmit_next(&mut |_, _| {})).unwrap();
    assert_eq!(mac.radio().transmitted.len(), 2);
    assert_eq!(
        mac.radio().transmitted_power.as_slice(),
        &[Some(-4), Some(-4)]
    );

    // A send that asks for nothing goes at its identity's power.
    mac.queue_unicast(local_id, &peer_key, b"plain", &SendOptions::default())
        .unwrap();
    for _ in 0..4 {
        mac.clock().advance_ms(1_000);
        block_on(mac.transmit_next(&mut |_, _| {})).unwrap();
    }
    assert_eq!(
        mac.radio().transmitted_power.as_slice(),
        &[Some(-4), Some(-4), Some(20)]
    );
}

#[test]
fn receive_one_auto_derives_registered_unicast_peer_state() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_key = *remote.public_key();
    let peer_id = mac.add_peer(peer_key).unwrap();
    let keys = mac.crypto().derive_pairwise_keys(
        &SharedSecret([0u8; 32]),
        mac.identity(local_id).unwrap().identity().public_key(),
        &peer_key,
    );
    let dst_hint = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();

    mac.radio_mut()
        .queue_received_unicast(&remote, &keys, &dst_hint, b"hello", true);

    let mut seen = None;
    let handled = block_on(mac.receive_one(|identity, event| {
        if let Some(packet) = received_of_type(&event, PacketType::Unicast) {
            seen = Some((
                identity,
                packet.from_key().unwrap(),
                packet.payload_bytes().to_vec(),
                packet.ack_requested(),
            ));
        }
    }))
    .unwrap();

    assert!(handled);
    assert_eq!(seen, Some((local_id, peer_key, b"hello".to_vec(), true)));
    assert!(
        mac.identity(local_id)
            .unwrap()
            .peer_crypto()
            .get(&peer_id)
            .is_some()
    );
}

#[test]
fn receive_one_delivers_unicast_without_ack_when_not_requested() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_key = *remote.public_key();
    let peer_id = mac.add_peer(peer_key).unwrap();
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    mac.install_pairwise_keys(local_id, peer_id, keys.clone())
        .unwrap();
    let dst_hint = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();

    mac.radio_mut()
        .queue_received_unicast(&remote, &keys, &dst_hint, b"hello", false);

    let mut seen = false;
    let handled = block_on(mac.receive_one(|_, event| {
        if let Some(packet) = received_of_type(&event, PacketType::Unicast) {
            seen = !packet.ack_requested();
        }
    }))
    .unwrap();

    assert!(handled);
    assert!(seen);
    assert!(mac.tx_queue().is_empty());
}

#[test]
fn receive_one_suppresses_ack_for_buffered_frame_already_acked_by_the_device() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_key = *remote.public_key();
    let peer_id = mac.add_peer(peer_key).unwrap();
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    mac.install_pairwise_keys(local_id, peer_id, keys.clone())
        .unwrap();
    let dst_hint = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();

    mac.radio_mut().rx_buffered = Some(RxBuffered {
        age_s: 300,
        acked: true,
    });
    mac.radio_mut()
        .queue_received_unicast(&remote, &keys, &dst_hint, b"hello", true);

    let mut seen = None;
    let handled = block_on(mac.receive_one(|identity, event| {
        if let Some(packet) = received_of_type(&event, PacketType::Unicast) {
            seen = Some((identity, packet.payload_bytes().to_vec()));
        }
    }))
    .unwrap();

    // The frame is delivered, but the device that queued it already put
    // an ack on the air; emitting another would be a duplicate minutes
    // after the exchange settled.
    assert!(handled);
    assert_eq!(seen, Some((local_id, b"hello".to_vec())));
    assert!(mac.tx_queue().is_empty());
}

#[test]
fn receive_one_still_acks_a_buffered_frame_the_device_left_unacked() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_key = *remote.public_key();
    let peer_id = mac.add_peer(peer_key).unwrap();
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    mac.install_pairwise_keys(local_id, peer_id, keys.clone())
        .unwrap();
    let dst_hint = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();

    mac.radio_mut().rx_buffered = Some(RxBuffered {
        age_s: 300,
        acked: false,
    });
    mac.radio_mut()
        .queue_received_unicast(&remote, &keys, &dst_hint, b"hello", true);

    let handled = block_on(mac.receive_one(|_, _| {})).unwrap();

    // The sender may still be on the retry ladder; the MAC's own
    // duplicate-ack window governs, exactly as for a live reception.
    assert!(handled);
    let queued = mac.tx_queue_mut().pop_next().unwrap();
    assert_eq!(queued.priority, TxPriority::ImmediateAck);
    let header = PacketHeader::parse(queued.frame.as_slice()).unwrap();
    assert_eq!(header.fcf.packet_type(), PacketType::MacAck);
}

#[test]
fn receive_one_backdates_a_buffered_frame_by_its_reported_age() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_key = *remote.public_key();
    let peer_id = mac.add_peer(peer_key).unwrap();
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    mac.install_pairwise_keys(local_id, peer_id, keys.clone())
        .unwrap();
    let dst_hint = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();

    mac.clock().advance_ms(100_000);
    let now_ms = mac.clock().now_ms();
    mac.radio_mut().rx_buffered = Some(RxBuffered {
        age_s: 40,
        acked: false,
    });
    mac.radio_mut()
        .queue_received_unicast(&remote, &keys, &dst_hint, b"hello", false);

    let mut rx_meta = None;
    let handled = block_on(mac.receive_one(|_, event| {
        if let Some(packet) = received_of_type(&event, PacketType::Unicast) {
            rx_meta = Some(*packet.rx());
        }
    }))
    .unwrap();

    assert!(handled);
    let rx_meta = rx_meta.unwrap();
    assert_eq!(rx_meta.received_at_ms(), Some(now_ms - 40_000));
    assert_eq!(rx_meta.buffered_age_s(), 40);
}

#[test]
fn receive_one_does_not_learn_routes_or_observations_from_a_buffered_frame() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_key = *remote.public_key();
    let peer_id = mac.add_peer(peer_key).unwrap();
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    mac.install_pairwise_keys(local_id, peer_id, keys.clone())
        .unwrap();
    let dst_hint = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();
    let trace = [RepeaterHint([0x01, 0x02]), RepeaterHint([0x03, 0x04])];

    mac.radio_mut().rx_buffered = Some(RxBuffered {
        age_s: 300,
        acked: false,
    });
    mac.radio_mut().queue_received_unicast_with_route(
        &remote,
        &keys,
        &dst_hint,
        b"hello",
        false,
        7,
        None,
        Some(&trace),
        None,
    );

    let handled = block_on(mac.receive_one(|_, _| {})).unwrap();

    // A minutes-old frame proves nothing about the mesh as it stands:
    // the trace's route may be gone, and its transmitter may be off the
    // air. Live traffic re-teaches whatever is still true.
    assert!(handled);
    assert_eq!(mac.peer_registry().get(peer_id).unwrap().route, None);
    assert!(mac.transmitter_observations().is_empty());
}

/// The first hint of a trace route is the repeater whose transmission was
/// just heard; the rest of the trace, and the originator, were not.
#[test]
fn receive_one_observes_the_repeater_named_first_in_the_trace_route() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_id = mac.add_peer(*remote.public_key()).unwrap();
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    mac.install_pairwise_keys(local_id, peer_id, keys.clone())
        .unwrap();
    let dst_hint = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();
    let trace = [RepeaterHint([0x01, 0x02]), RepeaterHint([0x03, 0x04])];

    mac.radio_mut().queue_received_unicast_with_route(
        &remote,
        &keys,
        &dst_hint,
        b"hello",
        false,
        7,
        None,
        Some(&trace),
        None,
    );
    assert!(block_on(mac.receive_one(|_, _| {})).unwrap());

    let observed: Vec<RepeaterHint> = mac
        .transmitter_observations()
        .iter()
        .map(|entry| entry.hint)
        .collect();
    assert_eq!(observed, [RepeaterHint([0x01, 0x02])]);
}

/// A host attached over a point-to-point link is a neighbor like any other,
/// one no radio measured; a copy of what this stack's own antenna just sent
/// is not a neighbor at all.
#[test]
fn receive_one_observes_a_backhaul_neighbor_unmeasured_and_never_its_own_antenna() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_id = mac.add_peer(*remote.public_key()).unwrap();
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    mac.install_pairwise_keys(local_id, peer_id, keys.clone())
        .unwrap();
    let dst_hint = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();

    mac.radio_mut().rx_origin = RxOrigin::Backhaul;
    mac.radio_mut().queue_received_unicast_with_route(
        &remote,
        &keys,
        &dst_hint,
        b"hello",
        false,
        7,
        None,
        Some(&[RepeaterHint([0x01, 0x02])]),
        None,
    );
    assert!(block_on(mac.receive_one(|_, _| {})).unwrap());
    let entry = *mac
        .transmitter_observations()
        .get(&RepeaterHint([0x01, 0x02]))
        .expect("the backhaul neighbor is recorded");
    assert_eq!(entry.rssi_snr, None, "nothing measured the link");

    mac.radio_mut().rx_origin = RxOrigin::LocalTx;
    mac.radio_mut().queue_received_unicast_with_route(
        &remote,
        &keys,
        &dst_hint,
        b"again",
        false,
        8,
        None,
        Some(&[RepeaterHint([0x03, 0x04])]),
        None,
    );
    let _ = block_on(mac.receive_one(|_, _| {}));
    assert!(
        mac.transmitter_observations()
            .get(&RepeaterHint([0x03, 0x04]))
            .is_none(),
        "a copy of this antenna's own transmission names no neighbor"
    );
}

/// A trace that names this node as the hop just heard names no neighbor. Off
/// the air it is counted, since no such copy should exist there; a link that
/// routinely hands a node its own traffic back is not.
#[test]
fn receive_one_never_observes_its_own_repeater_hint() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_id = mac.add_peer(*remote.public_key()).unwrap();
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    mac.install_pairwise_keys(local_id, peer_id, keys.clone())
        .unwrap();
    let local_key = *mac.identity(local_id).unwrap().identity().public_key();
    let dst_hint = local_key.hint();
    let trace = [local_key.repeater_hint(), RepeaterHint([0x01, 0x02])];

    mac.radio_mut().queue_received_unicast_with_route(
        &remote,
        &keys,
        &dst_hint,
        b"hello",
        false,
        7,
        None,
        Some(&trace),
        None,
    );
    let _ = block_on(mac.receive_one(|_, _| {}));
    assert!(mac.transmitter_observations().is_empty());
    assert_eq!(mac.counters().rx_own_hint, 1);

    mac.radio_mut().rx_origin = RxOrigin::Backhaul;
    mac.radio_mut().queue_received_unicast_with_route(
        &remote,
        &keys,
        &dst_hint,
        b"again",
        false,
        8,
        None,
        Some(&trace),
        None,
    );
    let _ = block_on(mac.receive_one(|_, _| {}));
    assert!(mac.transmitter_observations().is_empty());
    assert_eq!(mac.counters().rx_own_hint, 1, "only the air is counted");
}

/// A frame that arrives with no trace hint came off its originator, and an
/// originator is not a repeater merely for having been heard.
#[test]
fn receive_one_does_not_observe_an_originator_as_a_repeater() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_id = mac.add_peer(*remote.public_key()).unwrap();
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    mac.install_pairwise_keys(local_id, peer_id, keys.clone())
        .unwrap();
    let dst_hint = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();

    // Heard directly with no trace at all, then directly again with a trace
    // the originator started and nobody added to.
    mac.radio_mut().queue_received_unicast_with_route(
        &remote, &keys, &dst_hint, b"hello", false, 7, None, None, None,
    );
    assert!(block_on(mac.receive_one(|_, _| {})).unwrap());
    mac.radio_mut().queue_received_unicast_with_route(
        &remote,
        &keys,
        &dst_hint,
        b"again",
        false,
        8,
        None,
        Some(&[]),
        None,
    );
    assert!(block_on(mac.receive_one(|_, _| {})).unwrap());

    assert!(mac.transmitter_observations().is_empty());
}

#[test]
fn receive_one_drops_replayed_unicast_after_first_delivery() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_key = *remote.public_key();
    let peer_id = mac.add_peer(peer_key).unwrap();
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    mac.install_pairwise_keys(local_id, peer_id, keys.clone())
        .unwrap();
    let dst_hint = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();

    mac.radio_mut()
        .queue_received_unicast(&remote, &keys, &dst_hint, b"hello", false);
    mac.radio_mut()
        .queue_received_unicast(&remote, &keys, &dst_hint, b"hello", false);

    let mut deliveries = 0;
    assert!(
        block_on(mac.receive_one(|_, event| {
            if is_received_type(&event, PacketType::Unicast) {
                deliveries += 1;
            }
        }))
        .unwrap()
    );

    assert!(
        !block_on(mac.receive_one(|_, event| {
            if is_received_type(&event, PacketType::Unicast) {
                deliveries += 1;
            }
        }))
        .unwrap()
    );

    assert_eq!(deliveries, 1);
    assert!(mac.tx_queue().is_empty());
}

#[test]
fn receive_one_reacks_duplicate_unicast_within_eight_counter_window() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_key = *remote.public_key();
    let peer_id = mac.add_peer(peer_key).unwrap();
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    mac.install_pairwise_keys(local_id, peer_id, keys.clone())
        .unwrap();
    let dst_hint = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();

    mac.radio_mut().queue_received_unicast_with_counter(
        &remote,
        &keys,
        &dst_hint,
        b"original",
        true,
        10,
    );
    let mut deliveries = 0;
    assert!(
        block_on(mac.receive_one(|_, event| {
            if is_received_type(&event, PacketType::Unicast) {
                deliveries += 1;
            }
        }))
        .unwrap()
    );
    let original_ack = mac.tx_queue_mut().pop_next().unwrap().frame;

    for counter in 11..=18 {
        mac.radio_mut().queue_received_unicast_with_counter(
            &remote,
            &keys,
            &dst_hint,
            &[counter as u8],
            false,
            counter,
        );
        assert!(block_on(mac.receive_one(|_, _| {})).unwrap());
    }

    // Past the re-ack holdoff, so the duplicate reads as a sender
    // retransmission rather than a flood copy of the first delivery.
    mac.clock().advance_ms(10_000);
    mac.radio_mut().queue_received_unicast_with_counter(
        &remote,
        &keys,
        &dst_hint,
        b"original",
        true,
        10,
    );
    assert!(
        block_on(mac.receive_one(|_, event| {
            if is_received_type(&event, PacketType::Unicast) {
                deliveries += 1;
            }
        }))
        .unwrap()
    );
    let duplicate_ack = mac.tx_queue_mut().pop_next().unwrap().frame;

    assert_eq!(deliveries, 1);
    assert_reack_keeps_the_trailer_and_adds_the_slack(&original_ack, &duplicate_ack);

    mac.radio_mut().queue_received_unicast_with_counter(
        &remote,
        &keys,
        &dst_hint,
        b"advance outside window",
        false,
        19,
    );
    assert!(block_on(mac.receive_one(|_, _| {})).unwrap());
    mac.radio_mut().queue_received_unicast_with_counter(
        &remote,
        &keys,
        &dst_hint,
        b"original",
        true,
        10,
    );
    let late = last_queued_received(&mac);
    // Nine behind and no longer remembered: never acknowledged, but held
    // while its sender is asked to vouch for it.
    let mut delivered = false;
    assert!(
        block_on(mac.receive_one(|_, event| {
            delivered |= matches!(event, MacEventRef::Received(_));
        }))
        .unwrap()
    );
    assert!(!delivered);
    let (_, named) = pop_verify_frame(&mut mac, &keys);
    assert_eq!(named, ack_mic_of(&late));
    assert!(mac.tx_queue().is_empty());
}

#[test]
fn receive_one_resynchronizes_peer_counter_after_out_of_window_restart() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_key = *remote.public_key();
    let peer_id = mac.add_peer(peer_key).unwrap();
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    mac.install_pairwise_keys(local_id, peer_id, keys.clone())
        .unwrap();
    let dst_hint = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();

    let key = mac.peer_registry().get(peer_id).unwrap().public_key;
    mac.rx_windows_mut()
        .get_mut(&key)
        .unwrap()
        .replay_window
        .reset(10_000, 1);

    mac.radio_mut().queue_received_unicast_with_counter(
        &remote,
        &keys,
        &dst_hint,
        b"hello after reboot",
        false,
        7,
    );

    assert!(!block_on(mac.receive_one(|_, _| {})).unwrap());

    let queued = mac
        .tx_queue_mut()
        .pop_next()
        .expect("counter resync should queue an echo request");
    let request_payload = decrypt_unicast_payload(queued.frame.as_slice(), &keys);
    let nonce = match request_payload.as_slice() {
        [payload_type, 4, a, b, c, d] if *payload_type == PayloadType::MacCommand as u8 => {
            u32::from_be_bytes([*a, *b, *c, *d])
        }
        other => panic!("unexpected echo request payload: {other:?}"),
    };

    let response = encode_echo_command_payload(5, &nonce.to_be_bytes());
    mac.radio_mut()
        .queue_received_unicast_with_counter(&remote, &keys, &dst_hint, &response, false, 8);

    let mut delivered = std::vec::Vec::new();
    assert!(
        block_on(mac.receive_one(|identity, event| {
            if let Some(packet) = received_of_type(&event, PacketType::Unicast) {
                assert_eq!(identity, local_id);
                delivered.push(packet.payload_bytes().to_vec());
            }
        }))
        .unwrap()
    );
    // The frame that provoked the probe stays dropped: its counter is
    // behind the baseline the response set, and nothing behind a
    // resynchronized baseline is accepted.
    assert_eq!(delivered, [response.to_vec()]);
    mac.radio_mut().queue_received_unicast_with_counter(
        &remote,
        &keys,
        &dst_hint,
        b"hello after reboot",
        false,
        7,
    );
    assert!(!block_on(mac.receive_one(|_, _| {})).unwrap());

    mac.radio_mut().queue_received_unicast_with_counter(
        &remote,
        &keys,
        &dst_hint,
        b"works again",
        false,
        9,
    );

    let mut delivered_again = None;
    assert!(
        block_on(mac.receive_one(|identity, event| {
            if let Some(packet) = received_of_type(&event, PacketType::Unicast) {
                delivered_again = Some((identity, packet.payload_bytes().to_vec()));
            }
        }))
        .unwrap()
    );
    assert_eq!(delivered_again, Some((local_id, b"works again".to_vec())));
}

/// The answer to our probe, withheld while newer frames from its sender
/// were accepted, finds the window already in step. Adopting its counter
/// would roll the window back and let those frames in a second time, so it
/// sets no baseline and prompts nothing.
#[test]
fn a_withheld_probe_answer_cannot_roll_the_window_back() {
    let (mut mac, _, remote, _, keys, dst_hint) = desynchronized_peer();
    let baseline = |mac: &TestMac| {
        mac.rx_windows()
            .get(remote.public_key())
            .unwrap()
            .replay_window
            .last_accepted
    };
    mac.radio_mut().queue_received_unicast_with_counter(
        &remote,
        &keys,
        &dst_hint,
        b"after reboot",
        false,
        7,
    );
    let (delivered, queued) = receive_and_collect(&mut mac);
    assert!(delivered.is_empty());
    let [probe] = queued.as_slice() else {
        panic!("one probe, not {} frames", queued.len());
    };
    let nonce = match decrypt_unicast_payload(probe, &keys).as_slice() {
        [_, 4, a, b, c, d] => u32::from_be_bytes([*a, *b, *c, *d]),
        other => panic!("unexpected probe payload: {other:?}"),
    };

    // The answer, kept back by whoever carried it.
    mac.radio_mut().queue_received_unicast_with_counter(
        &remote,
        &keys,
        &dst_hint,
        &encode_echo_command_payload(5, &nonce.to_be_bytes()),
        false,
        8,
    );
    let withheld = last_queued_received(&mac);
    mac.radio_mut().received.pop_back();

    // Meanwhile the peer's counter turns out to be where the window expected.
    let newer: std::vec::Vec<_> = (10_001..=10_010)
        .map(|counter| {
            mac.radio_mut().queue_received_unicast_with_counter(
                &remote, &keys, &dst_hint, b"newer", false, counter,
            );
            let frame = last_queued_received(&mac);
            assert_eq!(receive_and_collect(&mut mac).0, [b"newer".to_vec()]);
            frame
        })
        .collect();

    mac.radio_mut().queue_received_frame(&withheld);
    let (delivered, queued) = receive_and_collect(&mut mac);
    assert!(delivered.is_empty());
    assert!(queued.is_empty(), "nothing left to probe for");
    assert_eq!(baseline(&mac), 10_010);
    for frame in &newer {
        mac.radio_mut().queue_received_frame(frame);
        assert!(receive_and_collect(&mut mac).0.is_empty(), "replayed");
    }
}

/// A MAC holding a baseline of 10,000 for `remote`, so a frame from it at
/// counter 7 is far behind, the way it is after `remote` loses its counter.
fn desynchronized_peer() -> (
    TestMac,
    LocalIdentityId,
    DummyIdentity,
    PeerId,
    PairwiseKeys,
    umsh_core::NodeHint,
) {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_id = mac.add_peer(*remote.public_key()).unwrap();
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    mac.install_pairwise_keys(local_id, peer_id, keys.clone())
        .unwrap();
    let dst_hint = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();
    let key = mac.peer_registry().get(peer_id).unwrap().public_key;
    mac.rx_windows_mut()
        .get_mut(&key)
        .unwrap()
        .replay_window
        .reset(10_000, 1);
    (mac, local_id, remote, peer_id, keys, dst_hint)
}

/// The first four bytes of a frame's on-wire MIC: its `ack_mic`.
fn ack_mic_of(frame: &[u8]) -> [u8; 4] {
    let header = PacketHeader::parse(frame).unwrap();
    frame[header.mic_range.clone()][..4].try_into().unwrap()
}

/// The command and nonce of a Verify Frame or Frame Verified payload.
fn resync_command_of(payload: &[u8]) -> Option<(u8, u32)> {
    match payload {
        [payload_type, command @ (12 | 13), a, b, c, d]
            if *payload_type == PayloadType::MacCommand as u8 =>
        {
            Some((*command, u32::from_be_bytes([*a, *b, *c, *d])))
        }
        _ => None,
    }
}

/// Pop the queued Verify Frame: its nonce and the ack MIC it names.
fn pop_verify_frame(mac: &mut TestMac, keys: &PairwiseKeys) -> (u32, [u8; 4]) {
    let queued = mac
        .tx_queue_mut()
        .pop_next()
        .expect("a verify frame should be queued");
    let frame = queued.frame.as_slice();
    let header = PacketHeader::parse(frame).unwrap();
    assert_eq!(header.packet_type(), PacketType::Unicast);
    let payload = decrypt_unicast_payload(frame, keys);
    let Some((12, nonce)) = resync_command_of(payload.as_slice()) else {
        panic!("unexpected verify frame payload: {:?}", payload.as_slice());
    };
    let named = ack_mic_option_of(frame).expect("a verify frame names the frame it asks about");
    (nonce, named.as_slice().try_into().unwrap())
}

fn last_queued_received(mac: &TestMac) -> std::vec::Vec<u8> {
    mac.radio().received.back().unwrap().to_vec()
}

fn frame_verified_payload(nonce: u32) -> heapless::Vec<u8, 32> {
    encode_echo_command_payload(13, &nonce.to_be_bytes())
}

/// Receive one frame, returning what was delivered and what got queued.
fn receive_and_collect(
    mac: &mut TestMac,
) -> (
    std::vec::Vec<std::vec::Vec<u8>>,
    std::vec::Vec<std::vec::Vec<u8>>,
) {
    let mut delivered = std::vec::Vec::new();
    let _ = block_on(mac.receive_one(|_, event| {
        if let MacEventRef::Received(packet) = event {
            delivered.push(packet.payload_bytes().to_vec());
        }
    }))
    .unwrap();
    let mut queued = std::vec::Vec::new();
    while let Some(entry) = mac.tx_queue_mut().pop_next() {
        queued.push(entry.frame.to_vec());
    }
    (delivered, queued)
}

#[test]
fn far_behind_ack_frame_is_held_and_verified() {
    let (mut mac, _, remote, _, keys, dst_hint) = desynchronized_peer();
    mac.radio_mut().queue_received_unicast_with_counter(
        &remote,
        &keys,
        &dst_hint,
        b"hello after reboot",
        true,
        7,
    );
    let held = last_queued_received(&mac);

    let mut delivered = false;
    assert!(
        block_on(mac.receive_one(|_, event| {
            delivered |= matches!(event, MacEventRef::Received(_));
        }))
        .unwrap()
    );
    assert!(
        !delivered,
        "a held frame waits for its sender to vouch for it"
    );

    let (_, named) = pop_verify_frame(&mut mac, &keys);
    assert_eq!(named, ack_mic_of(&held));
    assert!(
        mac.tx_queue().is_empty(),
        "nothing acknowledges the held frame yet"
    );
}

/// A peer first heard at counter 100, then not again for longer than the
/// backward window's time bound: what arrives behind 100 is stale.
fn stale_since_first_contact() -> (TestMac, DummyIdentity, PairwiseKeys, umsh_core::NodeHint) {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_id = mac.add_peer(*remote.public_key()).unwrap();
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    mac.install_pairwise_keys(local_id, peer_id, keys.clone())
        .unwrap();
    let dst_hint = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();
    mac.radio_mut().queue_received_unicast_with_counter(
        &remote,
        &keys,
        &dst_hint,
        b"first contact",
        false,
        100,
    );
    let (delivered, _) = receive_and_collect(&mut mac);
    assert_eq!(delivered, [b"first contact".to_vec()]);
    mac.clock().advance_ms(crate::REPLAY_STALE_MS + 1_000);
    (mac, remote, keys, dst_hint)
}

/// An Echo Response that answers our probe from within the window sets
/// the baseline as one from outside it does: the stale frame that prompted
/// the probe, and every other counter behind the answer, stay refused.
#[test]
fn an_in_window_probe_answer_closes_the_window_behind_it() {
    let (mut mac, remote, keys, dst_hint) = stale_since_first_contact();
    mac.radio_mut()
        .queue_received_unicast_with_counter(&remote, &keys, &dst_hint, b"late", false, 97);
    let mut delivered = false;
    let _ = block_on(mac.receive_one(|_, event| {
        delivered |= matches!(event, MacEventRef::Received(_));
    }))
    .unwrap();
    assert!(!delivered);
    let queued = mac
        .tx_queue_mut()
        .pop_next()
        .expect("a stale frame prompts an echo request");
    let request = decrypt_unicast_payload(queued.frame.as_slice(), &keys);
    let nonce = match request.as_slice() {
        [payload_type, 4, a, b, c, d] if *payload_type == PayloadType::MacCommand as u8 => {
            u32::from_be_bytes([*a, *b, *c, *d])
        }
        other => panic!("unexpected echo request payload: {other:?}"),
    };

    let response = encode_echo_command_payload(5, &nonce.to_be_bytes());
    mac.radio_mut()
        .queue_received_unicast_with_counter(&remote, &keys, &dst_hint, &response, false, 101);
    let _ = receive_and_collect(&mut mac);

    for (body, counter) in [(&b"late"[..], 97), (&b"also late"[..], 99)] {
        mac.radio_mut()
            .queue_received_unicast_with_counter(&remote, &keys, &dst_hint, body, false, counter);
        let (delivered, _) = receive_and_collect(&mut mac);
        assert!(
            delivered.is_empty(),
            "counter {counter} is behind the answer"
        );
    }
    mac.radio_mut().queue_received_unicast_with_counter(
        &remote,
        &keys,
        &dst_hint,
        b"works again",
        false,
        102,
    );
    let (delivered, _) = receive_and_collect(&mut mac);
    assert_eq!(delivered, [b"works again".to_vec()]);
}

/// A probe answer that comes after something accepted from the peer has
/// put the window in step settles the probe and moves nothing: the slots
/// that frame left open stay open.
#[test]
fn an_in_window_probe_answer_after_the_window_moved_closes_nothing() {
    let (mut mac, remote, keys, dst_hint) = stale_since_first_contact();
    mac.radio_mut()
        .queue_received_unicast_with_counter(&remote, &keys, &dst_hint, b"late", false, 97);
    let _ = block_on(mac.receive_one(|_, _| {})).unwrap();
    let queued = mac
        .tx_queue_mut()
        .pop_next()
        .expect("a stale frame prompts an echo request");
    let request = decrypt_unicast_payload(queued.frame.as_slice(), &keys);
    let nonce = match request.as_slice() {
        [payload_type, 4, a, b, c, d] if *payload_type == PayloadType::MacCommand as u8 => {
            u32::from_be_bytes([*a, *b, *c, *d])
        }
        other => panic!("unexpected echo request payload: {other:?}"),
    };

    mac.radio_mut()
        .queue_received_unicast_with_counter(&remote, &keys, &dst_hint, b"newer", false, 101);
    let (delivered, _) = receive_and_collect(&mut mac);
    assert_eq!(delivered, [b"newer".to_vec()]);
    let response = encode_echo_command_payload(5, &nonce.to_be_bytes());
    mac.radio_mut()
        .queue_received_unicast_with_counter(&remote, &keys, &dst_hint, &response, false, 102);
    let _ = receive_and_collect(&mut mac);

    mac.radio_mut().queue_received_unicast_with_counter(
        &remote,
        &keys,
        &dst_hint,
        b"reordered",
        false,
        99,
    );
    let (delivered, _) = receive_and_collect(&mut mac);
    assert_eq!(delivered, [b"reordered".to_vec()]);
}

/// A Frame Verified within the window sets the baseline too: the held
/// frame it vouches for is delivered, and nothing else behind it is.
#[test]
fn an_in_window_frame_verified_closes_the_window_behind_it() {
    let (mut mac, remote, keys, dst_hint) = stale_since_first_contact();
    mac.radio_mut()
        .queue_received_unicast_with_counter(&remote, &keys, &dst_hint, b"held", true, 97);
    let _ = block_on(mac.receive_one(|_, _| {})).unwrap();
    let (nonce, _) = pop_verify_frame(&mut mac, &keys);

    mac.radio_mut().queue_received_unicast_with_counter(
        &remote,
        &keys,
        &dst_hint,
        &frame_verified_payload(nonce),
        true,
        101,
    );
    let (delivered, _) = receive_and_collect(&mut mac);
    assert_eq!(delivered, [b"held".to_vec()]);

    mac.radio_mut().queue_received_unicast_with_counter(
        &remote,
        &keys,
        &dst_hint,
        b"also late",
        false,
        99,
    );
    let (delivered, _) = receive_and_collect(&mut mac);
    assert!(delivered.is_empty());
    mac.radio_mut().queue_received_unicast_with_counter(
        &remote,
        &keys,
        &dst_hint,
        b"works again",
        false,
        102,
    );
    let (delivered, _) = receive_and_collect(&mut mac);
    assert_eq!(delivered, [b"works again".to_vec()]);
}

#[test]
fn frame_verified_delivers_the_held_frame_and_adopts_its_counter() {
    let (mut mac, _, remote, _, keys, dst_hint) = desynchronized_peer();
    mac.radio_mut().queue_received_unicast_with_counter(
        &remote,
        &keys,
        &dst_hint,
        b"hello after reboot",
        true,
        7,
    );
    let held = last_queued_received(&mac);
    let _ = block_on(mac.receive_one(|_, _| {})).unwrap();
    let (nonce, _) = pop_verify_frame(&mut mac, &keys);

    mac.radio_mut().queue_received_unicast_with_counter(
        &remote,
        &keys,
        &dst_hint,
        &frame_verified_payload(nonce),
        true,
        8,
    );
    let answer = last_queued_received(&mac);
    let (delivered, queued) = receive_and_collect(&mut mac);

    // The held frame is delivered; the answer is the MAC's own business.
    assert_eq!(delivered, [b"hello after reboot".to_vec()]);
    // One acknowledgment, the answer's, standing for the held frame too.
    assert_eq!(queued.len(), 1);
    let ack = PacketHeader::parse(&queued[0]).unwrap();
    assert_eq!(ack.packet_type(), PacketType::MacAck);
    assert_eq!(queued[0][ack.mic_range.clone()][..4], ack_mic_of(&answer));
    assert_ne!(ack_mic_of(&answer), ack_mic_of(&held));

    // The answer's counter is the new baseline: what follows it is taken,
    // what precedes it—the held frame's copies included—is not.
    mac.radio_mut().queue_received_frame(&held);
    let (delivered, queued) = receive_and_collect(&mut mac);
    assert!(delivered.is_empty() && queued.is_empty());
    mac.radio_mut().queue_received_unicast_with_counter(
        &remote,
        &keys,
        &dst_hint,
        b"works again",
        false,
        9,
    );
    let (delivered, _) = receive_and_collect(&mut mac);
    assert_eq!(delivered, [b"works again".to_vec()]);
}

#[test]
fn a_released_frame_ahead_of_its_frame_verified_is_delivered_once() {
    let (mut mac, _, remote, _, keys, dst_hint) = desynchronized_peer();
    mac.radio_mut().queue_received_unicast_with_counter(
        &remote,
        &keys,
        &dst_hint,
        b"hello after reboot",
        true,
        7,
    );
    let held = last_queued_received(&mac);
    let _ = block_on(mac.receive_one(|_, _| {})).unwrap();
    let (nonce, _) = pop_verify_frame(&mut mac, &keys);

    // A baseline below the held frame's own counter.
    mac.radio_mut().queue_received_unicast_with_counter(
        &remote,
        &keys,
        &dst_hint,
        &frame_verified_payload(nonce),
        true,
        5,
    );
    let (delivered, _) = receive_and_collect(&mut mac);
    assert_eq!(delivered, [b"hello after reboot".to_vec()]);

    mac.radio_mut().queue_received_frame(&held);
    let (delivered, _) = receive_and_collect(&mut mac);
    assert!(
        delivered.is_empty(),
        "a copy of a released frame is a duplicate"
    );
}

#[test]
fn frame_verified_with_a_foreign_nonce_is_discarded_unacked() {
    let (mut mac, _, remote, _, keys, dst_hint) = desynchronized_peer();
    mac.radio_mut().queue_received_unicast_with_counter(
        &remote,
        &keys,
        &dst_hint,
        b"hello after reboot",
        true,
        7,
    );
    let _ = block_on(mac.receive_one(|_, _| {})).unwrap();
    let (nonce, _) = pop_verify_frame(&mut mac, &keys);

    mac.radio_mut().queue_received_unicast_with_counter(
        &remote,
        &keys,
        &dst_hint,
        &frame_verified_payload(nonce ^ 1),
        true,
        8,
    );
    let (delivered, queued) = receive_and_collect(&mut mac);
    assert!(delivered.is_empty());
    assert!(queued.is_empty(), "a refused answer is never acknowledged");

    // The frame is still held for the real answer.
    mac.radio_mut().queue_received_unicast_with_counter(
        &remote,
        &keys,
        &dst_hint,
        &frame_verified_payload(nonce),
        true,
        9,
    );
    let (delivered, _) = receive_and_collect(&mut mac);
    assert_eq!(delivered, [b"hello after reboot".to_vec()]);
}

#[test]
fn frame_verified_after_the_hold_expires_is_not_acked() {
    let (mut mac, _, remote, _, keys, dst_hint) = desynchronized_peer();
    mac.radio_mut().queue_received_unicast_with_counter(
        &remote,
        &keys,
        &dst_hint,
        b"hello after reboot",
        true,
        7,
    );
    let _ = block_on(mac.receive_one(|_, _| {})).unwrap();
    let (nonce, _) = pop_verify_frame(&mut mac, &keys);

    mac.clock().advance_ms(10 * 60 * 1000);
    mac.radio_mut().queue_received_unicast_with_counter(
        &remote,
        &keys,
        &dst_hint,
        &frame_verified_payload(nonce),
        true,
        8,
    );
    let (delivered, queued) = receive_and_collect(&mut mac);
    assert!(delivered.is_empty());
    assert!(
        queued.is_empty(),
        "an answer for a frame no longer held is not acknowledged, so its sender reports it failed"
    );
}

#[test]
fn recorded_frame_verified_cannot_release_a_later_hold() {
    let (mut mac, _, remote, _, keys, dst_hint) = desynchronized_peer();
    mac.radio_mut().queue_received_unicast_with_counter(
        &remote,
        &keys,
        &dst_hint,
        b"hello after reboot",
        true,
        7,
    );
    let held = last_queued_received(&mac);
    let _ = block_on(mac.receive_one(|_, _| {})).unwrap();
    let (nonce, _) = pop_verify_frame(&mut mac, &keys);
    mac.radio_mut().queue_received_unicast_with_counter(
        &remote,
        &keys,
        &dst_hint,
        &frame_verified_payload(nonce),
        true,
        8,
    );
    let answer = last_queued_received(&mac);
    let (delivered, _) = receive_and_collect(&mut mac);
    assert_eq!(delivered, [b"hello after reboot".to_vec()]);

    // The peer moves on, far enough that the old frame reads as a gap again.
    mac.radio_mut()
        .queue_received_unicast_with_counter(&remote, &keys, &dst_hint, b"later", false, 3_000);
    let (delivered, _) = receive_and_collect(&mut mac);
    assert_eq!(delivered, [b"later".to_vec()]);

    // A replay of the old frame is held and asked about afresh...
    mac.radio_mut().queue_received_frame(&held);
    let _ = block_on(mac.receive_one(|_, _| {})).unwrap();
    let (second_nonce, _) = pop_verify_frame(&mut mac, &keys);
    assert_ne!(second_nonce, nonce);

    // ...and the answer recorded from the first exchange no longer matches.
    mac.radio_mut().queue_received_frame(&answer);
    let (delivered, queued) = receive_and_collect(&mut mac);
    assert!(delivered.is_empty());
    assert!(queued.is_empty());
}

#[test]
fn verify_is_rate_limited_per_peer_and_reuses_its_nonce() {
    let (mut mac, _, remote, _, keys, dst_hint) = desynchronized_peer();
    mac.radio_mut().queue_received_unicast_with_counter(
        &remote,
        &keys,
        &dst_hint,
        b"hello after reboot",
        true,
        7,
    );
    let held = last_queued_received(&mac);
    let _ = block_on(mac.receive_one(|_, _| {})).unwrap();
    let (nonce, _) = pop_verify_frame(&mut mac, &keys);

    // Another copy inside the interval: still held, not asked about again.
    mac.radio_mut().queue_received_frame(&held);
    let (delivered, queued) = receive_and_collect(&mut mac);
    assert!(delivered.is_empty() && queued.is_empty());

    // After it, the same frame is asked about again, with the same nonce.
    mac.clock().advance_ms(5_000);
    mac.radio_mut().queue_received_frame(&held);
    let _ = block_on(mac.receive_one(|_, _| {})).unwrap();
    let (again, _) = pop_verify_frame(&mut mac, &keys);
    assert_eq!(again, nonce);

    // A different frame inside the interval is dropped, not asked about.
    mac.radio_mut()
        .queue_received_unicast_with_counter(&remote, &keys, &dst_hint, b"another", true, 6);
    let (delivered, queued) = receive_and_collect(&mut mac);
    assert!(delivered.is_empty() && queued.is_empty());

    // After it, the different frame takes the held one's place.
    mac.clock().advance_ms(5_000);
    mac.radio_mut()
        .queue_received_unicast_with_counter(&remote, &keys, &dst_hint, b"another", true, 6);
    // (Its nonce differs too, being derived from the frame; that needs a
    // real cipher to show, so `verify_nonce_binds_frame_baseline_and_key`
    // covers it.)
    let replacement = last_queued_received(&mac);
    let _ = block_on(mac.receive_one(|_, _| {})).unwrap();
    let (_, named) = pop_verify_frame(&mut mac, &keys);
    assert_eq!(named, ack_mic_of(&replacement));
}

#[test]
fn resync_commands_never_prompt_a_probe() {
    let (mut mac, _, remote, _, keys, dst_hint) = desynchronized_peer();
    // An answer with nothing held, far outside the window, asking for an ack.
    mac.radio_mut().queue_received_unicast_with_counter(
        &remote,
        &keys,
        &dst_hint,
        &frame_verified_payload(0x0102_0304),
        true,
        7,
    );
    let (delivered, queued) = receive_and_collect(&mut mac);
    assert!(delivered.is_empty());
    assert!(queued.is_empty());

    // A request naming nothing outstanding, far outside the window.
    mac.radio_mut().queue_received_unicast_naming(
        &remote,
        &keys,
        &dst_hint,
        &encode_echo_command_payload(12, &[1, 2, 3, 4]),
        false,
        8,
        [9; 4],
    );
    let (delivered, queued) = receive_and_collect(&mut mac);
    assert!(delivered.is_empty());
    assert!(queued.is_empty());
}

/// A contact-exchange session key with a peer whose window stands at
/// 10,000, as [`desynchronized_peer`] sets one up for a long-term identity.
#[cfg(feature = "software-crypto")]
fn meet_session_peer() -> (
    TestMac,
    LocalIdentityId,
    DummyIdentity,
    PairwiseKeys,
    umsh_core::NodeHint,
) {
    let mut mac = make_mac();
    let parent = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let session = mac
        .register_meet_identity(
            parent,
            umsh_crypto::software::SoftwareIdentity::from_secret_bytes(&[0x55; 32]),
        )
        .unwrap();
    mac.identity_mut(session)
        .unwrap()
        .set_tx_power_dbm(Some(-12));
    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_id = mac.add_peer(*remote.public_key()).unwrap();
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    mac.install_pairwise_keys(session, peer_id, keys.clone())
        .unwrap();
    let dst_hint = mac
        .identity(session)
        .unwrap()
        .identity()
        .public_key()
        .hint();
    mac.rx_windows_mut()
        .get_mut(remote.public_key())
        .unwrap()
        .replay_window
        .reset(10_000, 1);
    (mac, session, remote, keys, dst_hint)
}

/// A session key answers for nothing but Meet: an Echo Request or a
/// Verify Frame addressed to it earns the MAC ack it asks for, and no
/// answer, and is never delivered. A Meet from a full source is.
#[cfg(feature = "software-crypto")]
#[test]
fn a_session_key_acks_a_mac_command_and_answers_nothing_else() {
    let (mut mac, _, remote, keys, dst_hint) = meet_session_peer();
    let verify_frame = [PayloadType::MacCommand as u8, 12, 1, 2, 3, 4];
    let echo_request = encode_echo_command_payload(4, &[9, 8, 7, 6]);
    for (counter, payload) in [(10_001, &echo_request[..]), (10_002, &verify_frame[..])] {
        mac.radio_mut()
            .queue_received_unicast_with_counter(&remote, &keys, &dst_hint, payload, true, counter);
        let (delivered, queued) = receive_and_collect(&mut mac);
        assert!(delivered.is_empty());
        assert_eq!(queued.len(), 1, "the MAC ack alone");
        let header = PacketHeader::parse(&queued[0]).unwrap();
        assert_eq!(header.fcf.packet_type(), PacketType::MacAck);
    }
    assert_eq!(mac.counters().rx_session_refused, 2);

    let meet = [PayloadType::Meet as u8, 3, 0x11];
    mac.radio_mut()
        .queue_received_unicast_with_counter(&remote, &keys, &dst_hint, &meet, true, 10_003);
    let (delivered, queued) = receive_and_collect(&mut mac);
    assert_eq!(delivered, [meet.to_vec()]);
    assert_eq!(queued.len(), 1);
    assert_eq!(mac.counters().rx_session_refused, 2);

    // A Meet naming its source by hint is refused like any other payload.
    mac.rx_windows_mut()
        .get_mut(remote.public_key())
        .unwrap()
        .replay_window
        .reset(1, 1);
    mac.radio_mut().queue_received_unicast_with_source_hint(
        remote.public_key().hint(),
        &keys,
        &dst_hint,
        &meet,
        true,
    );
    let (delivered, queued) = receive_and_collect(&mut mac);
    assert!(delivered.is_empty());
    assert_eq!(queued.len(), 1, "the MAC ack alone");
    assert_eq!(mac.counters().rx_session_refused, 3);
}

/// A frame a session key's window refuses is dropped: no probe, no hold
/// and Verify Frame, and no counter resync, whether or not it asks for an
/// ack.
#[cfg(feature = "software-crypto")]
#[test]
fn a_session_key_answers_no_refused_counter_frame() {
    let (mut mac, session, remote, keys, dst_hint) = meet_session_peer();
    let echo_request = encode_echo_command_payload(4, &[9, 8, 7, 6]);
    let meet = [PayloadType::Meet as u8, 3, 0x11];
    for (counter, payload, ack) in [
        (7, &meet[..], true),
        (8, &meet[..], false),
        (9, &echo_request[..], false),
        (10_000 - 50, &echo_request[..], true),
    ] {
        mac.radio_mut()
            .queue_received_unicast_with_counter(&remote, &keys, &dst_hint, payload, ack, counter);
        let (delivered, queued) = receive_and_collect(&mut mac);
        assert!(delivered.is_empty());
        assert!(queued.is_empty());
    }
    assert!(!mac.has_frames_in_flight(session));
}

/// A session key's frame goes out at the session's power and stays in
/// flight until its acknowledgment arrives or its window closes. Its owner
/// removes the key only then.
#[cfg(feature = "software-crypto")]
#[test]
fn a_session_frame_is_in_flight_until_acked_or_given_up() {
    let (mut mac, session, remote, _, _) = meet_session_peer();
    let peer_key = *remote.public_key();
    let options = SendOptions::default()
        .with_ack_requested(true)
        .with_full_source()
        .no_flood();

    // Acknowledged.
    let receipt = mac
        .queue_unicast(session, &peer_key, b"end", &options)
        .unwrap()
        .unwrap();
    assert!(mac.has_frames_in_flight(session));
    block_on(mac.transmit_next(&mut |_, _| {})).unwrap();
    assert!(mac.has_frames_in_flight(session));
    let ack_v = mac
        .identity(session)
        .unwrap()
        .pending_ack(&receipt)
        .unwrap()
        .ack_v;
    assert_eq!(
        mac.complete_ack(&peer_key, &ack_v),
        Some((session, receipt))
    );
    assert!(!mac.has_frames_in_flight(session));
    mac.clock().advance_ms(D_ACK_MS);

    // Never acknowledged: sent once, at the session's power, and in flight
    // until its acknowledgment window closes.
    let receipt = mac
        .queue_unicast(session, &peer_key, b"identity", &options)
        .unwrap()
        .unwrap();
    block_on(mac.transmit_next(&mut |_, _| {})).unwrap();
    assert!(mac.has_frames_in_flight(session));
    let deadline = mac
        .identity(session)
        .unwrap()
        .pending_ack(&receipt)
        .unwrap()
        .ack_deadline_ms;
    let mut timed_out = false;
    mac.service_pending_ack_timeouts(|_, event| {
        timed_out |= matches!(event, MacEventRef::AckTimeout { .. });
    });
    assert!(!timed_out);
    assert!(mac.has_frames_in_flight(session));
    mac.clock()
        .advance_ms(deadline.saturating_sub(mac.clock().now_ms()) + 1);
    mac.service_pending_ack_timeouts(|_, event| {
        timed_out |= matches!(event, MacEventRef::AckTimeout { .. });
    });
    assert!(timed_out);
    assert!(!mac.has_frames_in_flight(session));
    let powers = &mac.radio().transmitted_power;
    assert_eq!(powers.len(), 2);
    assert!(powers.iter().all(|power| *power == Some(-12)));
}

/// Whether `frame`, sealed under `keys`, is an Echo Request.
fn is_echo_request(frame: &[u8], keys: &PairwiseKeys) -> bool {
    matches!(
        decrypt_unicast_payload(frame, keys).as_slice(),
        [payload_type, 4, _, _, _, _] if *payload_type == PayloadType::MacCommand as u8
    )
}

/// A counter just past the backward window is as much a disagreement as
/// one far outside it: held and verified when it asks for an ack, probed
/// with an Echo Request when not, on group unicast as on unicast.
#[test]
fn a_near_gap_is_resynchronized_like_a_far_one() {
    let (mut mac, _local_id, remote, peer_id, keys, dst_hint) = desynchronized_peer();
    mac.radio_mut().queue_received_unicast_with_counter(
        &remote,
        &keys,
        &dst_hint,
        b"late",
        true,
        10_000 - 100,
    );
    let held = last_queued_received(&mac);
    let _ = block_on(mac.receive_one(|_, _| {})).unwrap();
    let (_, named) = pop_verify_frame(&mut mac, &keys);
    assert_eq!(named, ack_mic_of(&held));

    mac.radio_mut().queue_received_unicast_with_counter(
        &remote,
        &keys,
        &dst_hint,
        b"late, unacked",
        false,
        10_000 - 50,
    );
    let (delivered, queued) = receive_and_collect(&mut mac);
    assert!(delivered.is_empty());
    assert_eq!(queued.len(), 1);
    assert!(is_echo_request(&queued[0], &keys));

    // Past the hold's retry interval, so the group unicast may take its place.
    mac.clock().advance_ms(5_000);
    let group_key = GroupKey([0x5A; 32]);
    let group_keys = mac.crypto().derive_group_keys(&group_key);
    mac.add_group(group_key).unwrap();
    let key = mac.peer_registry().get(peer_id).unwrap().public_key;
    mac.rx_windows_mut()
        .get_mut(&key)
        .unwrap()
        .replay_window
        .reset(13 + 100, 1);
    mac.radio_mut().queue_received_group_unicast(
        &remote,
        &keys,
        &group_keys,
        &dst_hint,
        b"late",
        true,
    );
    let (delivered, queued) = receive_and_collect(&mut mac);
    assert!(delivered.is_empty());
    assert_eq!(queued.len(), 1, "a Verify Frame over the group");
    let payload = decrypt_group_unicast_payload(&queued[0], &keys, &group_keys);
    assert!(matches!(
        resync_command_of(payload.as_slice()),
        Some((12, _))
    ));
}

/// A late copy of a frame the window still remembers is only late: it is
/// dropped without a probe, however far behind.
#[test]
fn a_remembered_late_copy_is_dropped_without_a_probe() {
    let (mut mac, _local_id, remote, _peer_id, keys, dst_hint) = desynchronized_peer();
    mac.radio_mut()
        .queue_received_unicast_with_counter(&remote, &keys, &dst_hint, b"first", true, 10_001);
    let first = last_queued_received(&mac);
    let (delivered, _) = receive_and_collect(&mut mac);
    assert_eq!(delivered, [b"first".to_vec()]);
    mac.radio_mut()
        .queue_received_unicast_with_counter(&remote, &keys, &dst_hint, b"later", false, 10_100);
    let (delivered, _) = receive_and_collect(&mut mac);
    assert_eq!(delivered, [b"later".to_vec()]);

    mac.radio_mut().queue_received_frame(&first);
    let (delivered, queued) = receive_and_collect(&mut mac);
    assert!(delivered.is_empty());
    assert!(queued.is_empty());
}

/// A copy of an accepted frame stays a replay once its MIC has aged out:
/// the backward window still records its counter as spent, so it is not
/// held for its sender to vouch for, which would deliver it again.
#[test]
fn a_spent_counter_stays_spent_past_the_time_bound() {
    let (mut mac, _local_id, remote, _peer_id, keys, dst_hint) = desynchronized_peer();
    mac.radio_mut()
        .queue_received_unicast_with_counter(&remote, &keys, &dst_hint, b"first", true, 10_001);
    let first = last_queued_received(&mac);
    let (delivered, _) = receive_and_collect(&mut mac);
    assert_eq!(delivered, [b"first".to_vec()]);

    mac.clock().advance_ms(crate::REPLAY_STALE_MS + 1_000);
    mac.radio_mut().queue_received_frame(&first);
    let (delivered, queued) = receive_and_collect(&mut mac);
    assert!(delivered.is_empty());
    assert!(queued.is_empty(), "no Verify Frame for a spent counter");
}

/// Two nodes each outside the other's window, each probing the other: an
/// Echo Request the window refuses is still answered, ahead of the probe it
/// prompts, so both ends adopt a baseline and traffic flows again.
#[test]
fn mutually_desynchronized_peers_resynchronize() {
    let (mut mac, _, remote, _, keys, dst_hint) = desynchronized_peer();
    let peer_key = *remote.public_key();
    // The peer probes us with a counter our window refuses.
    let peer_nonce = 0x5EED_0001u32;
    mac.radio_mut().queue_received_unicast_with_counter(
        &remote,
        &keys,
        &dst_hint,
        &encode_echo_command_payload(4, &peer_nonce.to_be_bytes()),
        false,
        7,
    );
    let (delivered, queued) = receive_and_collect(&mut mac);
    assert!(
        delivered.is_empty(),
        "a refused Echo Request is not delivered"
    );
    assert_eq!(queued.len(), 2, "the answer, then our own probe");

    // First our answer, echoing the peer's nonce...
    assert_eq!(
        decrypt_unicast_payload(&queued[0], &keys).as_slice(),
        encode_echo_command_payload(5, &peer_nonce.to_be_bytes()).as_slice()
    );
    let answer_counter = PacketHeader::parse(&queued[0])
        .unwrap()
        .sec_info
        .unwrap()
        .frame_counter;
    // ...then our probe, with the next counter, so it falls inside the
    // window the peer adopts from the answer.
    assert!(is_echo_request(&queued[1], &keys));
    let probe = PacketHeader::parse(&queued[1]).unwrap();
    assert_eq!(probe.sec_info.unwrap().frame_counter, answer_counter + 1);
    let our_nonce = match decrypt_unicast_payload(&queued[1], &keys).as_slice() {
        [_, 4, a, b, c, d] => u32::from_be_bytes([*a, *b, *c, *d]),
        other => panic!("unexpected probe payload: {other:?}"),
    };
    // The refused request moved nothing.
    assert_eq!(
        mac.rx_windows()
            .get(&peer_key)
            .unwrap()
            .replay_window
            .last_accepted,
        10_000
    );

    // The peer, now holding our baseline, answers our probe; its counter is
    // still outside our window, and the answer is what resets it.
    mac.radio_mut().queue_received_unicast_with_counter(
        &remote,
        &keys,
        &dst_hint,
        &encode_echo_command_payload(5, &our_nonce.to_be_bytes()),
        false,
        8,
    );
    let _ = receive_and_collect(&mut mac);
    assert_eq!(
        mac.rx_windows()
            .get(&peer_key)
            .unwrap()
            .replay_window
            .last_accepted,
        8
    );

    mac.radio_mut().queue_received_unicast_with_counter(
        &remote,
        &keys,
        &dst_hint,
        b"works again",
        false,
        9,
    );
    let (delivered, _) = receive_and_collect(&mut mac);
    assert_eq!(delivered, [b"works again".to_vec()]);
}

/// A sender keeps no more acknowledgment-requested sends awaiting one peer
/// than the receiver's backward window, refusing the next before it spends
/// a counter; other peers are unaffected.
#[test]
fn acked_sends_to_one_peer_stay_within_the_backward_window() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    let mut peers = std::vec::Vec::new();
    for seed in [0xAB, 0xAC] {
        let key = *DummyIdentity::new([seed; 32]).public_key();
        let peer_id = mac.add_peer(key).unwrap();
        mac.install_pairwise_keys(local_id, peer_id, keys.clone())
            .unwrap();
        peers.push(key);
    }
    let acked = SendOptions::default().with_ack_requested(true);
    for _ in 0..crate::MAX_ACKED_IN_FLIGHT_PER_PEER {
        mac.queue_unicast(local_id, &peers[0], b"x", &acked)
            .unwrap();
    }
    let counter = mac.identity(local_id).unwrap().frame_counter();
    assert_eq!(
        mac.queue_unicast(local_id, &peers[0], b"x", &acked),
        Err(SendError::PendingAckFull)
    );
    assert_eq!(mac.counters().tx_peer_in_flight_full, 1);
    assert_eq!(mac.identity(local_id).unwrap().frame_counter(), counter);
    assert!(
        mac.queue_unicast(local_id, &peers[0], b"x", &SendOptions::default())
            .is_ok()
    );
    assert!(mac.queue_unicast(local_id, &peers[1], b"x", &acked).is_ok());
}

#[test]
fn group_unicast_far_behind_ack_frame_is_verified_over_its_group() {
    let (mut mac, _, remote, _, keys, dst_hint) = desynchronized_peer();
    let group_key = GroupKey([0x5A; 32]);
    let group_hint = mac.crypto().derive_group_hint(&group_key);
    let group_keys = mac.crypto().derive_group_keys(&group_key);
    mac.add_group(group_key).unwrap();
    mac.radio_mut().queue_received_group_unicast(
        &remote,
        &keys,
        &group_keys,
        &dst_hint,
        b"hello after reboot",
        true,
    );
    let held = last_queued_received(&mac);
    let _ = block_on(mac.receive_one(|_, _| {})).unwrap();

    let queued = mac
        .tx_queue_mut()
        .pop_next()
        .expect("a verify frame should be queued");
    let header = PacketHeader::parse(queued.frame.as_slice()).unwrap();
    assert_eq!(header.packet_type(), PacketType::GroupUnicast);
    assert_eq!(header.group, Some(group_hint));
    let payload = decrypt_group_unicast_payload(queued.frame.as_slice(), &keys, &group_keys);
    let Some((12, nonce)) = resync_command_of(payload.as_slice()) else {
        panic!("unexpected verify frame payload: {:?}", payload.as_slice());
    };
    assert_eq!(
        ack_mic_option_of(queued.frame.as_slice()).as_deref(),
        Some(ack_mic_of(&held).as_slice())
    );

    mac.radio_mut().queue_received_group_unicast_with_counter(
        &remote,
        &keys,
        &group_keys,
        &dst_hint,
        &frame_verified_payload(nonce),
        true,
        14,
    );
    let mut delivered = std::vec::Vec::new();
    let _ = block_on(mac.receive_one(|_, event| {
        if let MacEventRef::Received(packet) = event {
            delivered.push((
                packet.payload_bytes().to_vec(),
                packet.group().map(|group| group.hint),
            ));
        }
    }))
    .unwrap();
    assert_eq!(
        delivered,
        [(b"hello after reboot".to_vec(), Some(group_hint))]
    );
    let ack = mac.tx_queue_mut().pop_next().expect("the answer is acked");
    assert_eq!(
        PacketHeader::parse(ack.frame.as_slice())
            .unwrap()
            .packet_type(),
        PacketType::MacAck
    );
}

/// A stand-in block cipher that actually mixes: every output byte depends
/// on the key and every input byte. Neither invertible nor secure—only
/// enough that a truncated CMAC over it reflects all of its input, which an
/// identity cipher's would not.
struct MixingCipher([u8; 32]);
impl AesCipher for MixingCipher {
    fn encrypt_block(&self, block: &mut [u8; 16]) {
        use std::hash::{Hash, Hasher};
        let input = *block;
        for (index, chunk) in block.chunks_mut(8).enumerate() {
            let mut hasher = std::collections::hash_map::DefaultHasher::new();
            (index, &self.0, &input).hash(&mut hasher);
            chunk.copy_from_slice(&hasher.finish().to_be_bytes());
        }
    }
    fn decrypt_block(&self, _block: &mut [u8; 16]) {
        unimplemented!("CMAC only encrypts")
    }
}

struct MixingAes;
impl AesProvider for MixingAes {
    type Cipher = MixingCipher;
    fn new_cipher(&self, key: &[u8; 32]) -> Self::Cipher {
        MixingCipher(*key)
    }
}

#[test]
fn verify_nonce_binds_frame_baseline_and_key() {
    let crypto = CryptoEngine::new(MixingAes, DummySha);
    let key = [7u8; 32];
    let mut window = ReplayWindow::new();
    window.reset(10_000, 1);
    let ack_v = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
    let nonce = crate::coordinator::derive_verify_nonce(&crypto, &key, &ack_v, &window);

    // Derived again, not stored: the same inputs give the same nonce.
    assert_eq!(
        crate::coordinator::derive_verify_nonce(&crypto, &key, &ack_v, &window),
        nonce
    );
    // A different frame held in its place, even one differing only in the
    // last byte of its V, gets its own.
    let mut other = ack_v;
    other[15] ^= 1;
    assert_ne!(
        crate::coordinator::derive_verify_nonce(&crypto, &key, &other, &window),
        nonce
    );
    // Once the window moves, as an exchange moves it, the old nonce is gone.
    let mut moved = window.clone();
    moved.accept(10_001, &[0; 16], 2);
    assert_ne!(
        crate::coordinator::derive_verify_nonce(&crypto, &key, &ack_v, &moved),
        nonce
    );
    // So is a window that was never established.
    let mut fresh = ReplayWindow::new();
    fresh.last_accepted = window.last_accepted;
    assert_ne!(
        crate::coordinator::derive_verify_nonce(&crypto, &key, &ack_v, &fresh),
        nonce
    );
    // And a new boot draws a new key.
    assert_ne!(
        crate::coordinator::derive_verify_nonce(&crypto, &[8u8; 32], &ack_v, &window),
        nonce
    );
}

/// Receive a Verify Frame from `remote` naming `ack_mic`, at `counter`.
fn receive_verify_frame(
    mac: &mut TestMac,
    local_id: LocalIdentityId,
    remote: &DummyIdentity,
    keys: &PairwiseKeys,
    ack_mic: [u8; 4],
    nonce: u32,
    counter: u32,
) -> std::vec::Vec<(SendReceipt, bool)> {
    let dst_hint = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();
    mac.radio_mut().queue_received_unicast_naming(
        remote,
        keys,
        &dst_hint,
        &encode_echo_command_payload(12, &nonce.to_be_bytes()),
        false,
        counter,
        ack_mic,
    );
    let mut outcomes = std::vec::Vec::new();
    let _ = block_on(mac.receive_one(|_, event| match event {
        MacEventRef::AckReceived { receipt, .. } => outcomes.push((receipt, true)),
        MacEventRef::AckTimeout { receipt, .. } => outcomes.push((receipt, false)),
        MacEventRef::Received(_) => panic!("a verify frame is never delivered"),
        _ => {}
    }))
    .unwrap();
    outcomes
}

/// The queued Frame Verified: its receipt, its frame, and its nonce.
fn find_frame_verified(
    mac: &TestMac,
    keys: &PairwiseKeys,
) -> Option<(SendReceipt, std::vec::Vec<u8>, u32)> {
    mac.tx_queue().iter().find_map(|entry| {
        let payload = decrypt_unicast_payload(entry.frame.as_slice(), keys);
        match resync_command_of(payload.as_slice()) {
            Some((13, nonce)) => Some((entry.receipt?, entry.frame.to_vec(), nonce)),
            _ => None,
        }
    })
}

#[test]
fn verify_frame_holds_the_named_send_and_answers() {
    let remote = DummyIdentity::new([0xAB; 32]);
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    let (mut mac, local_id, receipt, trailer) = pending_request_to(&remote, &keys);
    let request = mac
        .identity(local_id)
        .unwrap()
        .pending_ack(&receipt)
        .unwrap()
        .resend
        .frame
        .to_vec();

    let outcomes = receive_verify_frame(
        &mut mac,
        local_id,
        &remote,
        &keys,
        trailer[..4].try_into().unwrap(),
        0xA1B2_C3D4,
        40,
    );
    assert!(
        outcomes.is_empty(),
        "the named Ack MIC asks about the send; it does not acknowledge it"
    );

    let (answer_receipt, answer, nonce) =
        find_frame_verified(&mac, &keys).expect("the send is vouched for");
    assert_eq!(nonce, 0xA1B2_C3D4);
    assert!(PacketHeader::parse(&answer).unwrap().ack_requested());
    assert_eq!(
        answer_receipt, receipt,
        "the answer runs under the send's receipt"
    );
    assert!(
        mac.tx_queue()
            .iter()
            .all(|entry| entry.frame.as_slice() != request.as_slice()),
        "the send itself is no longer retransmitted"
    );
    let pending = mac
        .identity(local_id)
        .unwrap()
        .pending_ack(&receipt)
        .unwrap();
    assert_ne!(pending.ack_v[..4], trailer[..4]);

    // A second request naming the same send finds nothing left to answer.
    let queued_before = mac.tx_queue().len();
    let _ = receive_verify_frame(
        &mut mac,
        local_id,
        &remote,
        &keys,
        trailer[..4].try_into().unwrap(),
        0xA1B2_C3D4,
        41,
    );
    assert_eq!(mac.tx_queue().len(), queued_before);
}

#[test]
fn frame_verified_ack_completes_the_held_send() {
    let remote = DummyIdentity::new([0xAB; 32]);
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    let (mut mac, local_id, receipt, trailer) = pending_request_to(&remote, &keys);
    let _ = receive_verify_frame(
        &mut mac,
        local_id,
        &remote,
        &keys,
        trailer[..4].try_into().unwrap(),
        7,
        40,
    );
    while block_on(mac.transmit_next(&mut |_, _| {}))
        .unwrap()
        .is_some()
    {}
    let answer_trailer = mac.ack_trailer_for_test(local_id, &receipt);

    mac.radio_mut().queue_received_mac_ack(answer_trailer);
    let mut acked = std::vec::Vec::new();
    let _ = block_on(mac.receive_one(|_, event| {
        if let MacEventRef::AckReceived { receipt, .. } = event {
            acked.push(receipt);
        }
    }))
    .unwrap();
    assert_eq!(acked, [receipt]);
    assert!(
        mac.identity(local_id)
            .unwrap()
            .pending_ack(&receipt)
            .is_none()
    );
}

/// A Frame Verified stands in for the send it vouches for, so its
/// acknowledgment earns no more than the send's would: a reply's, nothing.
#[test]
fn frame_verified_for_a_reply_earns_no_standing() {
    let remote = DummyIdentity::new([0xAB; 32]);
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    let (mut mac, local_id, receipt, trailer) = pending_send_to(
        &remote,
        &keys,
        &SendOptions::default()
            .with_ack_requested(true)
            .no_flood()
            .as_reply(),
    );
    let _ = receive_verify_frame(
        &mut mac,
        local_id,
        &remote,
        &keys,
        trailer[..4].try_into().unwrap(),
        7,
        40,
    );
    while block_on(mac.transmit_next(&mut |_, _| {}))
        .unwrap()
        .is_some()
    {}
    let answer_trailer = mac.ack_trailer_for_test(local_id, &receipt);

    mac.radio_mut().queue_received_mac_ack(answer_trailer);
    let mut acked = std::vec::Vec::new();
    let _ = block_on(mac.receive_one(|_, event| {
        if let MacEventRef::AckReceived { receipt, .. } = event {
            acked.push(receipt);
        }
    }))
    .unwrap();
    assert_eq!(acked, [receipt]);
    assert!(
        !mac.peer_registry()
            .lookup_by_key(remote.public_key())
            .unwrap()
            .1
            .acknowledged
    );
}

#[test]
fn unanswered_frame_verified_fails_the_held_send() {
    let remote = DummyIdentity::new([0xAB; 32]);
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    let (mut mac, local_id, receipt, trailer) = pending_request_to(&remote, &keys);
    let _ = receive_verify_frame(
        &mut mac,
        local_id,
        &remote,
        &keys,
        trailer[..4].try_into().unwrap(),
        7,
        40,
    );
    let mut outcomes = std::vec::Vec::new();
    for _ in 0..200 {
        while block_on(mac.transmit_next(&mut |_, _| {}))
            .unwrap()
            .is_some()
        {}
        mac.clock().advance_ms(1_000);
        mac.service_pending_ack_timeouts(|_, event| match event {
            MacEventRef::AckReceived { receipt, .. } => outcomes.push((receipt, true)),
            MacEventRef::AckTimeout { receipt, .. } => outcomes.push((receipt, false)),
            _ => {}
        });
        if !outcomes.is_empty() {
            break;
        }
    }
    assert_eq!(outcomes, [(receipt, false)]);
}

#[test]
fn verify_frame_naming_nothing_outstanding_is_ignored() {
    let remote = DummyIdentity::new([0xAB; 32]);
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    let (mut mac, local_id, receipt, trailer) = pending_request_to(&remote, &keys);
    let queued_before = mac.tx_queue().len();
    let outcomes = receive_verify_frame(&mut mac, local_id, &remote, &keys, [0xEE; 4], 7, 40);
    assert!(outcomes.is_empty());
    assert!(find_frame_verified(&mac, &keys).is_none());
    assert_eq!(mac.tx_queue().len(), queued_before);
    assert_eq!(
        mac.identity(local_id)
            .unwrap()
            .pending_ack(&receipt)
            .unwrap()
            .ack_v[..4],
        trailer[..4]
    );
}

#[test]
fn verify_frame_outside_the_window_adopts_its_counter_on_ack() {
    let remote = DummyIdentity::new([0xAB; 32]);
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    let (mut mac, local_id, receipt, trailer) = pending_request_to(&remote, &keys);
    let peer_id = mac
        .peer_registry()
        .lookup_by_key(remote.public_key())
        .unwrap()
        .0;
    let key = mac.peer_registry().get(peer_id).unwrap().public_key;
    mac.rx_windows_mut()
        .get_mut(&key)
        .unwrap()
        .replay_window
        .reset(10_000, 1);
    let dst_hint = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();

    // The requester lost its counter too: its Verify Frame is far behind.
    let _ = receive_verify_frame(
        &mut mac,
        local_id,
        &remote,
        &keys,
        trailer[..4].try_into().unwrap(),
        7,
        40,
    );
    assert!(
        find_frame_verified(&mac, &keys).is_some(),
        "answered all the same"
    );
    while block_on(mac.transmit_next(&mut |_, _| {}))
        .unwrap()
        .is_some()
    {}

    // Until the answer is acknowledged, the requester's next counter is
    // still refused.
    mac.radio_mut().queue_received_unicast_with_counter(
        &remote,
        &keys,
        &dst_hint,
        b"too soon",
        false,
        41,
    );
    let (delivered, _) = receive_and_collect(&mut mac);
    assert!(delivered.is_empty());

    let answer_trailer = mac.ack_trailer_for_test(local_id, &receipt);
    mac.radio_mut().queue_received_mac_ack(answer_trailer);
    let _ = block_on(mac.receive_one(|_, _| {})).unwrap();

    // Now the Verify Frame's counter is the baseline.
    mac.radio_mut()
        .queue_received_unicast_with_counter(&remote, &keys, &dst_hint, b"in step", false, 42);
    let (delivered, _) = receive_and_collect(&mut mac);
    assert_eq!(delivered, [b"in step".to_vec()]);
    mac.radio_mut()
        .queue_received_unicast_with_counter(&remote, &keys, &dst_hint, b"behind", false, 39);
    let (delivered, _) = receive_and_collect(&mut mac);
    assert!(delivered.is_empty());
}

#[test]
fn verify_frame_inside_the_window_follows_the_ordinary_rules() {
    let remote = DummyIdentity::new([0xAB; 32]);
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    let (mut mac, local_id, receipt, trailer) = pending_request_to(&remote, &keys);
    let dst_hint = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();
    mac.radio_mut()
        .queue_received_unicast_with_counter(&remote, &keys, &dst_hint, b"earlier", false, 50);
    let _ = receive_and_collect(&mut mac);

    // A replay inside the window is dropped, unanswered.
    let _ = receive_verify_frame(
        &mut mac,
        local_id,
        &remote,
        &keys,
        trailer[..4].try_into().unwrap(),
        7,
        50,
    );
    assert!(find_frame_verified(&mac, &keys).is_none());

    // A fresh one is accepted as usual and answered, and acknowledging the
    // answer resets nothing: the backward window still takes a late frame,
    // where a fresh baseline would have spent it.
    let _ = receive_verify_frame(
        &mut mac,
        local_id,
        &remote,
        &keys,
        trailer[..4].try_into().unwrap(),
        7,
        60,
    );
    assert!(find_frame_verified(&mac, &keys).is_some());
    while block_on(mac.transmit_next(&mut |_, _| {}))
        .unwrap()
        .is_some()
    {}
    let answer_trailer = mac.ack_trailer_for_test(local_id, &receipt);
    mac.radio_mut().queue_received_mac_ack(answer_trailer);
    let _ = block_on(mac.receive_one(|_, _| {})).unwrap();
    mac.radio_mut()
        .queue_received_unicast_with_counter(&remote, &keys, &dst_hint, b"late", false, 55);
    let (delivered, _) = receive_and_collect(&mut mac);
    assert_eq!(delivered, [b"late".to_vec()]);
}

#[test]
fn receive_one_unicast_with_ambiguous_hint_tries_candidate_peers() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let (candidate_a, candidate_b) = colliding_hint_peer_keys();
    let _peer_a = mac.add_peer(candidate_a).unwrap();
    let peer_b = mac.add_peer(candidate_b).unwrap();
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    mac.install_pairwise_keys(local_id, peer_b, keys.clone())
        .unwrap();
    let dst_hint = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();

    mac.radio_mut().queue_received_unicast_with_source_hint(
        candidate_b.hint(),
        &keys,
        &dst_hint,
        b"hello",
        false,
    );

    let mut seen = None;
    let handled = block_on(mac.receive_one(|identity, event| {
        if let Some(packet) = received_of_type(&event, PacketType::Unicast) {
            seen = Some((
                identity,
                packet.from_key().unwrap(),
                packet.payload_bytes().to_vec(),
                packet.ack_requested(),
            ));
        }
    }))
    .unwrap();

    assert!(handled);
    let (identity, from, payload, ack_requested) = seen.expect("event should be delivered");
    assert_eq!(identity, local_id);
    assert!(from == candidate_a || from == candidate_b);
    assert_eq!(payload, b"hello".to_vec());
    assert!(!ack_requested);
}

#[test]
fn receive_one_full_key_unicast_does_not_auto_register_when_disabled() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_key = *remote.public_key();
    let keys = mac.crypto().derive_pairwise_keys(
        &SharedSecret([0u8; 32]),
        mac.identity(local_id).unwrap().identity().public_key(),
        &peer_key,
    );
    let dst_hint = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();

    mac.radio_mut()
        .queue_received_unicast(&remote, &keys, &dst_hint, b"hello", false);

    let mut seen = false;
    let handled = block_on(mac.receive_one(|_, event| {
        if is_received_type(&event, PacketType::Unicast) {
            seen = true;
        }
    }))
    .unwrap();

    assert!(!handled);
    assert!(!seen);
    assert!(mac.peer_registry().lookup_by_key(&peer_key).is_none());
}

#[test]
fn receive_one_full_key_unicast_auto_registers_when_enabled() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_key = *remote.public_key();
    let keys = mac.crypto().derive_pairwise_keys(
        &SharedSecret([0u8; 32]),
        mac.identity(local_id).unwrap().identity().public_key(),
        &peer_key,
    );
    let dst_hint = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();
    mac.set_auto_register_full_key_peers(true);

    mac.radio_mut()
        .queue_received_unicast(&remote, &keys, &dst_hint, b"hello", false);

    let mut seen = None;
    let handled = block_on(mac.receive_one(|identity, event| {
        if let Some(packet) = received_of_type(&event, PacketType::Unicast) {
            seen = Some((
                identity,
                packet.from_key().unwrap(),
                packet.payload_bytes().to_vec(),
                packet.ack_requested(),
            ));
        }
    }))
    .unwrap();

    assert!(handled);
    assert_eq!(seen, Some((local_id, peer_key, b"hello".to_vec(), false)));
    let (peer_id, _) = mac.peer_registry().lookup_by_key(&peer_key).unwrap();
    assert!(
        mac.identity(local_id)
            .unwrap()
            .peer_crypto()
            .get(&peer_id)
            .is_some()
    );
}

#[test]
fn auto_registered_unicast_peer_does_not_displace_pinned_peer_when_registry_is_full() {
    let mut mac = make_small_peer_mac::<1>();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let pinned_key = test_pubkey(0xCD);
    let _pinned_id = mac.add_peer(pinned_key).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_key = *remote.public_key();
    let keys = mac.crypto().derive_pairwise_keys(
        &SharedSecret([0u8; 32]),
        mac.identity(local_id).unwrap().identity().public_key(),
        &peer_key,
    );
    let dst_hint = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();
    mac.set_auto_register_full_key_peers(true);

    mac.radio_mut()
        .queue_received_unicast(&remote, &keys, &dst_hint, b"hello", false);

    let handled = block_on(mac.receive_one(|_, _| {})).unwrap();

    assert!(!handled);
    assert!(mac.peer_registry().lookup_by_key(&pinned_key).is_some());
    assert!(mac.peer_registry().lookup_by_key(&peer_key).is_none());
}

#[test]
fn auto_registered_unicast_peer_reuses_oldest_auto_slot_when_registry_is_full() {
    let mut mac = make_small_peer_mac::<1>();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let first_remote = DummyIdentity::new([0xAB; 32]);
    let first_key = *first_remote.public_key();
    let second_remote = DummyIdentity::new([0xBC; 32]);
    let second_key = *second_remote.public_key();
    let dst_hint = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();
    mac.set_auto_register_full_key_peers(true);

    let first_keys = mac.crypto().derive_pairwise_keys(
        &SharedSecret([0u8; 32]),
        mac.identity(local_id).unwrap().identity().public_key(),
        &first_key,
    );
    mac.radio_mut()
        .queue_received_unicast(&first_remote, &first_keys, &dst_hint, b"first", false);
    assert!(block_on(mac.receive_one(|_, _| {})).unwrap());
    assert!(mac.peer_registry().lookup_by_key(&first_key).is_some());

    let second_keys = mac.crypto().derive_pairwise_keys(
        &SharedSecret([1u8; 32]),
        mac.identity(local_id).unwrap().identity().public_key(),
        &second_key,
    );
    mac.radio_mut().queue_received_unicast(
        &second_remote,
        &second_keys,
        &dst_hint,
        b"second",
        false,
    );

    let mut seen = None;
    assert!(
        block_on(mac.receive_one(|identity, event| {
            if let Some(packet) = received_of_type(&event, PacketType::Unicast) {
                seen = Some((identity, packet.from_key(), packet.payload_bytes().to_vec()));
            }
        }))
        .unwrap()
    );

    assert_eq!(seen, Some((local_id, Some(second_key), b"second".to_vec())));
    assert!(mac.peer_registry().lookup_by_key(&first_key).is_none());
    assert!(mac.peer_registry().lookup_by_key(&second_key).is_some());
}

/// Naming a key proves nothing. A frame that fails its MIC under the key it
/// claims leaves the registry exactly as it found it, however full.
#[test]
fn a_forged_full_key_unicast_evicts_nobody() {
    let mut mac = make_small_peer_mac::<1>();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let local_key = *mac.identity(local_id).unwrap().identity().public_key();
    let dst_hint = local_key.hint();
    mac.set_auto_register_full_key_peers(true);

    let honest = DummyIdentity::new([0xAB; 32]);
    let honest_key = *honest.public_key();
    let keys = mac
        .crypto()
        .derive_pairwise_keys(&SharedSecret([0u8; 32]), &local_key, &honest_key);
    mac.radio_mut()
        .queue_received_unicast(&honest, &keys, &dst_hint, b"hello", false);
    assert!(block_on(mac.receive_one(|_, _| {})).unwrap());
    let before = mac.peer_registry().lookup_by_key(&honest_key).unwrap().0;

    let forger = DummyIdentity::new([0xBC; 32]);
    let forger_key = *forger.public_key();
    let wrong = PairwiseKeys {
        k_enc: [0xEE; 32],
        k_mic: [0xEF; 32],
    };
    mac.radio_mut()
        .queue_received_unicast(&forger, &wrong, &dst_hint, b"forged", false);

    let mut delivered = false;
    block_on(mac.receive_one(|_, event| {
        delivered |= received_of_type(&event, PacketType::Unicast).is_some();
    }))
    .unwrap();

    assert!(!delivered);
    assert!(mac.peer_registry().lookup_by_key(&forger_key).is_none());
    assert_eq!(
        mac.peer_registry().lookup_by_key(&honest_key).unwrap().0,
        before
    );
}

/// A stranger an unauthenticated request asks this node to answer gets a
/// free slot, or one another unproven key holds, and never a proven peer's.
#[test]
fn an_unproven_peer_never_displaces_a_proven_one() {
    let mut mac = make_small_peer_mac::<1>();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let local_key = *mac.identity(local_id).unwrap().identity().public_key();
    let first = *DummyIdentity::new([0xAB; 32]).public_key();
    let second = *DummyIdentity::new([0xBC; 32]).public_key();

    // Unproven entries give way to one another.
    mac.ensure_unproven_peer(&first).unwrap();
    assert!(!mac.peer_registry().lookup_by_key(&first).unwrap().1.proven);
    mac.ensure_unproven_peer(&second).unwrap();
    assert!(mac.peer_registry().lookup_by_key(&first).is_none());
    assert!(mac.peer_registry().lookup_by_key(&second).is_some());

    // A frame that authenticates makes the entry a peer.
    mac.set_auto_register_full_key_peers(true);
    let remote = DummyIdentity::new([0xBC; 32]);
    let keys = mac
        .crypto()
        .derive_pairwise_keys(&SharedSecret([0u8; 32]), &local_key, &second);
    mac.radio_mut()
        .queue_received_unicast(&remote, &keys, &local_key.hint(), b"hello", false);
    assert!(block_on(mac.receive_one(|_, _| {})).unwrap());
    assert!(mac.peer_registry().lookup_by_key(&second).unwrap().1.proven);

    assert!(mac.ensure_unproven_peer(&first).is_err());
    assert!(mac.peer_registry().lookup_by_key(&first).is_none());
    assert!(mac.peer_registry().lookup_by_key(&second).is_some());

    // An explicit local decision still can.
    mac.ensure_transient_peer(&first).unwrap();
    assert!(mac.peer_registry().lookup_by_key(&first).is_some());
}

/// Receive a unicast to `local_id` from `source`'s full key, sealed under
/// `keys` or else the pairwise keys the two derive. Whether it was delivered.
fn receive_full_key_unicast<const PEERS: usize>(
    mac: &mut Mac<DummyPlatform, 4, PEERS, 8, 16, 16, 256, 64>,
    local_id: LocalIdentityId,
    source: &DummyIdentity,
    keys: Option<&PairwiseKeys>,
) -> bool {
    let local_key = *mac.identity(local_id).unwrap().identity().public_key();
    let derived = mac.crypto().derive_pairwise_keys(
        &SharedSecret([0u8; 32]),
        &local_key,
        source.public_key(),
    );
    mac.radio_mut().queue_received_unicast(
        source,
        keys.unwrap_or(&derived),
        &local_key.hint(),
        b"hello",
        false,
    );
    let mut delivered = false;
    block_on(mac.receive_one(|_, event| {
        delivered |= received_of_type(&event, PacketType::Unicast).is_some();
    }))
    .unwrap();
    delivered
}

/// Strangers displacing one another on their own frames are held to a quota
/// per window; a free slot is outside it. Past the quota a stranger's frame
/// registers nothing and is not delivered, until the window moves on.
#[test]
fn stranger_registrations_are_held_to_a_quota() {
    let mut mac = make_small_peer_mac::<2>();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    mac.set_auto_register_full_key_peers(true);
    // Two fill the table, then the quota's worth displace.
    let strangers: std::vec::Vec<DummyIdentity> = (0..=crate::AUTO_REGISTER_QUOTA as u8 + 2)
        .map(|index| DummyIdentity::new([0x40 + index; 32]))
        .collect();
    let (late, admitted) = strangers.split_last().unwrap();
    for stranger in admitted {
        assert!(receive_full_key_unicast(&mut mac, local_id, stranger, None));
    }
    assert_eq!(mac.counters().auto_register_over_quota, 0);

    assert!(!receive_full_key_unicast(&mut mac, local_id, late, None));
    assert!(
        mac.peer_registry()
            .lookup_by_key(late.public_key())
            .is_none()
    );
    assert_eq!(mac.counters().auto_register_over_quota, 1);

    mac.clock().advance_ms(crate::AUTO_REGISTER_WINDOW_MS);
    assert!(receive_full_key_unicast(&mut mac, local_id, late, None));
    assert!(
        mac.peer_registry()
            .lookup_by_key(late.public_key())
            .is_some()
    );
}

/// Each repeater on the way adds the same to the wait for an acknowledged
/// answer: one crossing for the question, and for each Route Retry the
/// answerer may make, two for the answer and its acknowledgment and one for
/// the retry.
#[test]
fn an_acknowledged_answer_is_waited_for_by_the_distance() {
    let mac = make_mac();
    let waits: std::vec::Vec<u64> = (1..=4)
        .map(|forwards| mac.acknowledged_answer_wait_ms(forwards))
        .collect();
    let step = waits[1] - waits[0];
    let retries = u64::from(crate::coordinator::ROUTE_RETRIES_PER_SEND);
    assert_eq!(step, mac.forward_crossing_ms() * (1 + 3 * retries));
    assert!(waits.windows(2).all(|pair| pair[1] - pair[0] == step));
    assert_eq!(
        mac.acknowledged_answer_wait_ms(0),
        waits[0],
        "never less than one"
    );
}

/// Acknowledging a reply earns no standing: anyone can get one by asking,
/// so the asker stays as displaceable as any other stranger.
#[test]
fn acknowledging_a_reply_earns_no_standing() {
    let mut mac = make_small_peer_mac::<1>();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    mac.set_auto_register_full_key_peers(true);
    let asker = DummyIdentity::new([0xAB; 32]);
    let asker_key = *asker.public_key();
    assert!(receive_full_key_unicast(&mut mac, local_id, &asker, None));

    let receipt = mac
        .queue_unicast(
            local_id,
            &asker_key,
            b"reply",
            &SendOptions::default()
                .with_ack_requested(true)
                .no_flood()
                .as_reply(),
        )
        .unwrap()
        .unwrap();
    let ack_v = mac
        .identity(local_id)
        .unwrap()
        .pending_ack(&receipt)
        .unwrap()
        .ack_v;
    assert!(mac.complete_ack(&asker_key, &ack_v).is_some());
    assert!(
        !mac.peer_registry()
            .lookup_by_key(&asker_key)
            .unwrap()
            .1
            .acknowledged
    );

    let second = DummyIdentity::new([0xBC; 32]);
    assert!(receive_full_key_unicast(&mut mac, local_id, &second, None));
    assert!(mac.peer_registry().lookup_by_key(&asker_key).is_none());
}

/// A peer that has acknowledged a send of ours is never displaced by a
/// stranger registering on its own frame, however full the table.
#[test]
fn a_stranger_never_displaces_a_peer_that_acknowledged_us() {
    let mut mac = make_small_peer_mac::<1>();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    mac.set_auto_register_full_key_peers(true);
    let first = DummyIdentity::new([0xAB; 32]);
    let first_key = *first.public_key();
    assert!(receive_full_key_unicast(&mut mac, local_id, &first, None));
    assert!(
        !mac.peer_registry()
            .lookup_by_key(&first_key)
            .unwrap()
            .1
            .acknowledged
    );

    let receipt = mac
        .queue_unicast(
            local_id,
            &first_key,
            b"reply",
            &SendOptions::default().with_ack_requested(true).no_flood(),
        )
        .unwrap()
        .unwrap();
    let ack_v = mac
        .identity(local_id)
        .unwrap()
        .pending_ack(&receipt)
        .unwrap()
        .ack_v;
    assert!(mac.complete_ack(&first_key, &ack_v).is_some());
    assert!(
        mac.peer_registry()
            .lookup_by_key(&first_key)
            .unwrap()
            .1
            .acknowledged
    );

    let second = DummyIdentity::new([0xBC; 32]);
    assert!(!receive_full_key_unicast(&mut mac, local_id, &second, None));
    assert!(mac.peer_registry().lookup_by_key(&first_key).is_some());
    assert!(
        mac.peer_registry()
            .lookup_by_key(second.public_key())
            .is_none()
    );
    assert_eq!(mac.counters().auto_register_no_slot, 1);
}

/// A full-key frame that fails to open is remembered with the keys its
/// source derived: the next frame from that key costs no ECDH, and the key's
/// real holder still registers.
#[test]
fn a_failed_open_is_remembered_without_refusing_the_key() {
    let mut mac = make_small_peer_mac::<4>();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    mac.set_auto_register_full_key_peers(true);
    let stranger = DummyIdentity::new([0xBC; 32]);
    let wrong = PairwiseKeys {
        k_enc: [0xEE; 32],
        k_mic: [0xEF; 32],
    };

    assert!(!receive_full_key_unicast(
        &mut mac,
        local_id,
        &stranger,
        Some(&wrong)
    ));
    assert_eq!(mac.counters().auto_register_failed_opens, 1);
    assert_eq!(mac.counters().auto_register_recalled, 0);
    assert!(!receive_full_key_unicast(
        &mut mac,
        local_id,
        &stranger,
        Some(&wrong)
    ));
    assert_eq!(mac.counters().auto_register_failed_opens, 2);
    assert_eq!(mac.counters().auto_register_recalled, 1);
    assert!(
        mac.peer_registry()
            .lookup_by_key(stranger.public_key())
            .is_none()
    );

    assert!(receive_full_key_unicast(
        &mut mac, local_id, &stranger, None
    ));
    assert_eq!(mac.counters().auto_register_recalled, 2);
    assert!(
        mac.peer_registry()
            .lookup_by_key(stranger.public_key())
            .is_some()
    );
}

/// A key that is not a curve point can never open a frame, so after its
/// first frame the next is passed over without being opened.
#[cfg(feature = "software-crypto")]
#[test]
fn a_key_that_is_not_a_point_is_passed_over() {
    let mut mac = make_small_peer_mac::<4>();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    mac.set_auto_register_full_key_peers(true);
    let public_key = (0u8..=255)
        .map(|byte| PublicKey([byte; 32]))
        .find(|key| !umsh_crypto::is_valid_ed25519_public_key(key))
        .unwrap();
    let bad = DummyIdentity {
        public_key,
        seed: [0; 32],
    };

    assert!(!receive_full_key_unicast(&mut mac, local_id, &bad, None));
    assert_eq!(mac.counters().auto_register_failed_opens, 1);
    assert!(!receive_full_key_unicast(&mut mac, local_id, &bad, None));
    assert_eq!(mac.counters().auto_register_failed_opens, 1);
    assert_eq!(mac.counters().auto_register_recalled, 1);
}

#[test]
fn receive_one_hint_only_unicast_never_auto_registers_unknown_peer() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_key = *remote.public_key();
    let keys = mac.crypto().derive_pairwise_keys(
        &SharedSecret([0u8; 32]),
        mac.identity(local_id).unwrap().identity().public_key(),
        &peer_key,
    );
    let dst_hint = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();
    mac.set_auto_register_full_key_peers(true);

    mac.radio_mut().queue_received_unicast_with_source_hint(
        peer_key.hint(),
        &keys,
        &dst_hint,
        b"hello",
        false,
    );

    let mut seen = false;
    let handled = block_on(mac.receive_one(|_, event| {
        if is_received_type(&event, PacketType::Unicast) {
            seen = true;
        }
    }))
    .unwrap();

    assert!(!handled);
    assert!(!seen);
    assert!(mac.peer_registry().lookup_by_key(&peer_key).is_none());
}

#[test]
fn receive_one_delivers_group_unicast_and_queues_immediate_ack() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_key = *remote.public_key();
    let peer_id = mac.add_peer(peer_key).unwrap();
    let pairwise = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    let group_key = GroupKey([0x5A; 32]);
    let group_hint = mac.crypto().derive_group_hint(&group_key);
    let group_keys = mac.crypto().derive_group_keys(&group_key);
    mac.install_pairwise_keys(local_id, peer_id, pairwise.clone())
        .unwrap();
    mac.add_group(group_key).unwrap();
    let dst_hint = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();

    mac.radio_mut().queue_received_group_unicast(
        &remote,
        &pairwise,
        &group_keys,
        &dst_hint,
        b"hello",
        true,
    );

    let mut seen = None;
    let handled = block_on(mac.receive_one(|identity, event| {
        if let Some(packet) = received_of_type(&event, PacketType::GroupUnicast) {
            seen = Some((
                identity,
                packet.from_key().unwrap(),
                packet.group().unwrap().hint,
                packet.payload_bytes().to_vec(),
                packet.ack_requested(),
            ));
        }
    }))
    .unwrap();

    assert!(handled);
    assert_eq!(
        seen,
        Some((local_id, peer_key, group_hint, b"hello".to_vec(), true))
    );
    let queued = mac.tx_queue_mut().pop_next().unwrap();
    assert_eq!(queued.priority, TxPriority::ImmediateAck);
    let header = PacketHeader::parse(queued.frame.as_slice()).unwrap();
    assert_eq!(header.fcf.packet_type(), PacketType::MacAck);
    assert_eq!(header.mic_range.len(), 8);
}

#[test]
fn receive_one_auto_derives_registered_group_unicast_peer_state() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_key = *remote.public_key();
    let peer_id = mac.add_peer(peer_key).unwrap();
    let pairwise = mac.crypto().derive_pairwise_keys(
        &SharedSecret([0u8; 32]),
        mac.identity(local_id).unwrap().identity().public_key(),
        &peer_key,
    );
    let group_key = GroupKey([0x5A; 32]);
    let group_hint = mac.crypto().derive_group_hint(&group_key);
    let group_keys = mac.crypto().derive_group_keys(&group_key);
    mac.add_group(group_key).unwrap();
    let dst_hint = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();

    mac.radio_mut().queue_received_group_unicast(
        &remote,
        &pairwise,
        &group_keys,
        &dst_hint,
        b"hello",
        true,
    );

    let mut seen = None;
    let handled = block_on(mac.receive_one(|identity, event| {
        if let Some(packet) = received_of_type(&event, PacketType::GroupUnicast) {
            seen = Some((
                identity,
                packet.from_key().unwrap(),
                packet.group().unwrap().hint,
                packet.payload_bytes().to_vec(),
                packet.ack_requested(),
            ));
        }
    }))
    .unwrap();

    assert!(handled);
    assert_eq!(
        seen,
        Some((local_id, peer_key, group_hint, b"hello".to_vec(), true))
    );
    assert!(
        mac.identity(local_id)
            .unwrap()
            .peer_crypto()
            .get(&peer_id)
            .is_some()
    );
}

#[test]
fn receive_one_full_key_group_unicast_auto_registers_when_enabled() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_key = *remote.public_key();
    let pairwise = mac.crypto().derive_pairwise_keys(
        &SharedSecret([0u8; 32]),
        mac.identity(local_id).unwrap().identity().public_key(),
        &peer_key,
    );
    let group_key = GroupKey([0x5A; 32]);
    let group_hint = mac.crypto().derive_group_hint(&group_key);
    let group_keys = mac.crypto().derive_group_keys(&group_key);
    mac.add_group(group_key).unwrap();
    mac.set_auto_register_full_key_peers(true);
    let dst_hint = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();

    mac.radio_mut().queue_received_group_unicast(
        &remote,
        &pairwise,
        &group_keys,
        &dst_hint,
        b"hello",
        false,
    );

    let mut seen = None;
    let handled = block_on(mac.receive_one(|identity, event| {
        if let Some(packet) = received_of_type(&event, PacketType::GroupUnicast) {
            seen = Some((
                identity,
                packet.from_key().unwrap(),
                packet.group().unwrap().hint,
                packet.payload_bytes().to_vec(),
                packet.ack_requested(),
            ));
        }
    }))
    .unwrap();

    assert!(handled);
    assert_eq!(
        seen,
        Some((local_id, peer_key, group_hint, b"hello".to_vec(), false))
    );
    let (peer_id, _) = mac.peer_registry().lookup_by_key(&peer_key).unwrap();
    assert!(
        mac.identity(local_id)
            .unwrap()
            .peer_crypto()
            .get(&peer_id)
            .is_some()
    );
}

#[test]
fn receive_one_hint_only_group_unicast_never_auto_registers_unknown_peer() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_key = *remote.public_key();
    let pairwise = mac.crypto().derive_pairwise_keys(
        &SharedSecret([0u8; 32]),
        mac.identity(local_id).unwrap().identity().public_key(),
        &peer_key,
    );
    let group_key = GroupKey([0x5A; 32]);
    let group_keys = mac.crypto().derive_group_keys(&group_key);
    mac.add_group(group_key).unwrap();
    mac.set_auto_register_full_key_peers(true);
    let dst_hint = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();

    mac.radio_mut()
        .queue_received_group_unicast_with_source_hint(
            peer_key.hint(),
            &pairwise,
            &group_keys,
            &dst_hint,
            b"hello",
            false,
        );

    let mut seen = false;
    let handled = block_on(mac.receive_one(|_, event| {
        if is_received_type(&event, PacketType::GroupUnicast) {
            seen = true;
        }
    }))
    .unwrap();

    assert!(!handled);
    assert!(!seen);
    assert!(mac.peer_registry().lookup_by_key(&peer_key).is_none());
}

#[test]
fn receive_one_delivers_unencrypted_group_unicast() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_key = *remote.public_key();
    let peer_id = mac.add_peer(peer_key).unwrap();
    let pairwise = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    let group_key = GroupKey([0x5A; 32]);
    let group_hint = mac.crypto().derive_group_hint(&group_key);
    let group_keys = mac.crypto().derive_group_keys(&group_key);
    mac.install_pairwise_keys(local_id, peer_id, pairwise.clone())
        .unwrap();
    mac.add_group(group_key).unwrap();
    let dst_hint = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();

    mac.radio_mut().queue_received_unencrypted_group_unicast(
        &remote,
        &pairwise,
        &group_keys,
        &dst_hint,
        b"hello",
        false,
    );

    let mut seen = None;
    let handled = block_on(mac.receive_one(|identity, event| {
        if let Some(packet) = received_of_type(&event, PacketType::GroupUnicast) {
            seen = Some((
                identity,
                packet.from_key().unwrap(),
                packet.group().unwrap().hint,
                packet.payload_bytes().to_vec(),
                packet.ack_requested(),
            ));
        }
    }))
    .unwrap();

    assert!(handled);
    assert_eq!(
        seen,
        Some((local_id, peer_key, group_hint, b"hello".to_vec(), false))
    );
    assert!(mac.tx_queue().is_empty());
}

#[test]
fn receive_one_delivers_source_routed_unicast_without_immediate_ack() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_key = *remote.public_key();
    let peer_id = mac.add_peer(peer_key).unwrap();
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    mac.install_pairwise_keys(local_id, peer_id, keys.clone())
        .unwrap();
    let dst_hint = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();
    let route = [RepeaterHint([0x44, 0x55])];

    mac.radio_mut().queue_received_unicast_with_route(
        &remote,
        &keys,
        &dst_hint,
        b"hello",
        true,
        7,
        None,
        None,
        Some(&route),
    );

    let mut seen = None;
    let handled = block_on(mac.receive_one(|identity, event| {
        if let Some(packet) = received_of_type(&event, PacketType::Unicast) {
            seen = Some((
                identity,
                packet.from_key().unwrap(),
                packet.payload_bytes().to_vec(),
                packet.ack_requested(),
            ));
        }
    }))
    .unwrap();

    assert!(handled);
    assert_eq!(seen, Some((local_id, peer_key, b"hello".to_vec(), true)));
    assert!(mac.tx_queue().is_empty());
}

#[test]
fn receive_one_delivers_source_routed_group_unicast_without_immediate_ack() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_key = *remote.public_key();
    let peer_id = mac.add_peer(peer_key).unwrap();
    let pairwise = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    mac.install_pairwise_keys(local_id, peer_id, pairwise.clone())
        .unwrap();

    let group_key = GroupKey([0x5A; 32]);
    let group_hint = mac.crypto().derive_group_hint(&group_key);
    mac.add_group(group_key).unwrap();
    let group_keys = mac
        .groups()
        .lookup_by_hint(&group_hint)
        .next()
        .unwrap()
        .derived
        .clone();
    let dst_hint = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();
    let route = [RepeaterHint([0x44, 0x55])];

    mac.radio_mut().queue_received_group_unicast_with_route(
        &remote,
        &pairwise,
        &group_keys,
        &dst_hint,
        b"hello",
        true,
        Some(&route),
    );

    let mut seen = None;
    let handled = block_on(mac.receive_one(|identity, event| {
        if let Some(packet) = received_of_type(&event, PacketType::GroupUnicast) {
            seen = Some((
                identity,
                packet.from_key().unwrap(),
                packet.group().unwrap().hint,
                packet.payload_bytes().to_vec(),
                packet.ack_requested(),
            ));
        }
    }))
    .unwrap();

    assert!(handled);
    assert_eq!(
        seen,
        Some((local_id, peer_key, group_hint, b"hello".to_vec(), true))
    );
    assert!(mac.tx_queue().is_empty());
}

#[test]
fn receive_one_drops_replayed_group_unicast_after_first_delivery() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_key = *remote.public_key();
    let peer_id = mac.add_peer(peer_key).unwrap();
    let pairwise = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    let group_key = GroupKey([0x5A; 32]);
    let group_keys = mac.crypto().derive_group_keys(&group_key);
    mac.install_pairwise_keys(local_id, peer_id, pairwise.clone())
        .unwrap();
    mac.add_group(group_key).unwrap();
    let dst_hint = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();

    mac.radio_mut().queue_received_group_unicast(
        &remote,
        &pairwise,
        &group_keys,
        &dst_hint,
        b"hello",
        false,
    );
    mac.radio_mut().queue_received_group_unicast(
        &remote,
        &pairwise,
        &group_keys,
        &dst_hint,
        b"hello",
        false,
    );

    let mut deliveries = 0;
    assert!(
        block_on(mac.receive_one(|_, event| {
            if is_received_type(&event, PacketType::GroupUnicast) {
                deliveries += 1;
            }
        }))
        .unwrap()
    );

    assert!(
        !block_on(mac.receive_one(|_, event| {
            if is_received_type(&event, PacketType::GroupUnicast) {
                deliveries += 1;
            }
        }))
        .unwrap()
    );

    assert_eq!(deliveries, 1);
}

#[test]
fn receive_one_reacks_duplicate_group_unicast_without_redelivery() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_key = *remote.public_key();
    let peer_id = mac.add_peer(peer_key).unwrap();
    let pairwise = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    let group_key = GroupKey([0x5A; 32]);
    let group_keys = mac.crypto().derive_group_keys(&group_key);
    mac.install_pairwise_keys(local_id, peer_id, pairwise.clone())
        .unwrap();
    mac.add_group(group_key).unwrap();
    let dst_hint = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();

    mac.radio_mut().queue_received_group_unicast(
        &remote,
        &pairwise,
        &group_keys,
        &dst_hint,
        b"hello",
        true,
    );
    mac.radio_mut().queue_received_group_unicast(
        &remote,
        &pairwise,
        &group_keys,
        &dst_hint,
        b"hello",
        true,
    );

    let mut deliveries = 0;
    assert!(
        block_on(mac.receive_one(|_, event| {
            if is_received_type(&event, PacketType::GroupUnicast) {
                deliveries += 1;
            }
        }))
        .unwrap()
    );
    let original_ack = mac.tx_queue_mut().pop_next().unwrap().frame;

    // Past the re-ack holdoff, so the duplicate reads as a sender
    // retransmission rather than a flood copy of the first delivery.
    mac.clock().advance_ms(10_000);
    assert!(
        block_on(mac.receive_one(|_, event| {
            if is_received_type(&event, PacketType::GroupUnicast) {
                deliveries += 1;
            }
        }))
        .unwrap()
    );
    let duplicate_ack = mac.tx_queue_mut().pop_next().unwrap().frame;

    assert_eq!(deliveries, 1);
    assert_reack_keeps_the_trailer_and_adds_the_slack(&original_ack, &duplicate_ack);
}

#[test]
fn receive_one_group_unicast_with_ambiguous_hint_tries_candidate_peers() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let (candidate_a, candidate_b) = colliding_hint_peer_keys();
    let _peer_a = mac.add_peer(candidate_a).unwrap();
    let peer_b = mac.add_peer(candidate_b).unwrap();
    let pairwise = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    let group_key = GroupKey([0x5A; 32]);
    let group_keys = mac.crypto().derive_group_keys(&group_key);
    let group_hint = group_keys.group_hint;
    mac.install_pairwise_keys(local_id, peer_b, pairwise.clone())
        .unwrap();
    mac.add_group(group_key).unwrap();
    let dst_hint = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();

    mac.radio_mut()
        .queue_received_group_unicast_with_source_hint(
            candidate_b.hint(),
            &pairwise,
            &group_keys,
            &dst_hint,
            b"hello",
            false,
        );

    let mut seen = None;
    let handled = block_on(mac.receive_one(|identity, event| {
        if let Some(packet) = received_of_type(&event, PacketType::GroupUnicast) {
            seen = Some((
                identity,
                packet.from_key().unwrap(),
                packet.group().unwrap().hint,
                packet.payload_bytes().to_vec(),
                packet.ack_requested(),
            ));
        }
    }))
    .unwrap();

    assert!(handled);
    let (identity, from, seen_group_hint, payload, ack_requested) =
        seen.expect("event should be delivered");
    assert_eq!(identity, local_id);
    assert!(from == candidate_a || from == candidate_b);
    assert_eq!(seen_group_hint, group_hint);
    assert_eq!(payload, b"hello".to_vec());
    assert!(!ack_requested);
}

#[test]
fn receive_one_repeater_forwards_group_unicast_using_original_encrypted_frame() {
    let mut mac = make_mac();
    mac.repeater_config_mut().mode = RepeaterMode::On;
    let repeater_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let repeater_hint = mac
        .identity(repeater_id)
        .unwrap()
        .identity()
        .public_key()
        .repeater_hint();

    let remote = DummyIdentity::new([0xAB; 32]);
    let pairwise = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    let group_key = GroupKey([0x5A; 32]);
    let group_hint = mac.crypto().derive_group_hint(&group_key);
    mac.add_group(group_key).unwrap();
    let group_keys = mac
        .groups()
        .lookup_by_hint(&group_hint)
        .next()
        .unwrap()
        .derived
        .clone();
    let dst_hint = umsh_core::NodeHint([0x77, 0x66, 0x55]);
    let source_route = [repeater_hint, RepeaterHint([0x21, 0x22])];
    let original = build_received_group_unicast_frame(
        &remote,
        &pairwise,
        &group_keys,
        &dst_hint,
        b"hello",
        false,
        Some(&source_route),
    );

    mac.radio_mut().queue_received_frame(original.as_slice());

    let handled = block_on(mac.receive_one(|_, _| {})).unwrap();

    assert!(handled);
    let forwarded = mac.tx_queue_mut().pop_next().unwrap();
    let original_header = PacketHeader::parse(original.as_slice()).unwrap();
    let forwarded_header = PacketHeader::parse(forwarded.frame.as_slice()).unwrap();
    assert_eq!(
        &forwarded.frame.as_slice()
            [forwarded_header.body_range.start - 8..forwarded_header.body_range.start],
        &original.as_slice()
            [original_header.body_range.start - 8..original_header.body_range.start],
    );
}

#[test]
fn receive_one_delivers_multicast_for_known_group() {
    let mut mac = make_mac();
    let first_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let second_id = mac.add_identity(DummyIdentity::new([0x20; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_key = *remote.public_key();
    let group_key = GroupKey([0x5A; 32]);
    let group_hint = mac.crypto().derive_group_hint(&group_key);
    mac.add_peer(peer_key).unwrap();
    mac.add_group(group_key).unwrap();

    let derived = mac.crypto().derive_group_keys(&group_key);
    let keys = PairwiseKeys {
        k_enc: derived.k_enc,
        k_mic: derived.k_mic,
    };
    mac.radio_mut()
        .queue_received_multicast(&remote, group_hint, &keys, b"group");

    let mut seen =
        heapless::Vec::<(LocalIdentityId, PublicKey, GroupHint, std::vec::Vec<u8>), 4>::new();
    let handled = block_on(mac.receive_one(|identity, event| {
        if let Some(packet) = received_of_type(&event, PacketType::Multicast) {
            seen.push((
                identity,
                packet.from_key().unwrap(),
                packet.group().unwrap().hint,
                packet.payload_bytes().to_vec(),
            ))
            .unwrap();
        }
    }))
    .unwrap();

    assert!(handled);
    assert_eq!(
        seen.as_slice(),
        &[
            (first_id, peer_key, group_hint, b"group".to_vec()),
            (second_id, peer_key, group_hint, b"group".to_vec()),
        ]
    );
}

/// A session identity answers for its long-term one, which hears the group
/// once, not again through each session it holds.
#[cfg(feature = "software-crypto")]
#[test]
fn receive_one_delivers_multicast_once_to_an_identity_with_a_session() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let ephemeral = umsh_crypto::software::SoftwareIdentity::from_secret_bytes(&[0x55; 32]);
    mac.register_ephemeral(local_id, ephemeral, test_session_peer())
        .unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let group_key = GroupKey([0x5A; 32]);
    let group_hint = mac.crypto().derive_group_hint(&group_key);
    mac.add_peer(*remote.public_key()).unwrap();
    mac.add_group(group_key).unwrap();
    let derived = mac.crypto().derive_group_keys(&group_key);
    let keys = PairwiseKeys {
        k_enc: derived.k_enc,
        k_mic: derived.k_mic,
    };
    mac.radio_mut()
        .queue_received_multicast(&remote, group_hint, &keys, b"group");

    let mut seen = std::vec::Vec::new();
    let handled = block_on(mac.receive_one(|identity, event| {
        if received_of_type(&event, PacketType::Multicast).is_some() {
            seen.push(identity);
        }
    }))
    .unwrap();

    assert!(handled);
    assert_eq!(seen, [local_id]);
}

/// A MAC command is addressed to one node, and only a command whose own
/// definition provides rules for multicast or broadcast is acted on when it
/// arrives that way (mac-commands.md). The built-in Echo reply is not one of
/// them: answering a multicast ping would hand one frame a reply from every
/// member of the group.
#[test]
fn receive_one_does_not_answer_an_echo_request_carried_by_multicast() {
    let mut mac = make_mac();
    let _local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let group_key = GroupKey([0x5A; 32]);
    let group_hint = mac.crypto().derive_group_hint(&group_key);
    mac.add_peer(*remote.public_key()).unwrap();
    mac.add_group(group_key).unwrap();

    let derived = mac.crypto().derive_group_keys(&group_key);
    let keys = PairwiseKeys {
        k_enc: derived.k_enc,
        k_mic: derived.k_mic,
    };
    // PayloadType::MacCommand, Echo Request, one byte of echo data.
    let echo_request = [PayloadType::MacCommand as u8, 4, 0x7E];
    mac.radio_mut()
        .queue_received_multicast(&remote, group_hint, &keys, &echo_request);

    assert!(block_on(mac.receive_one(|_, _| {})).unwrap());
    assert!(
        mac.tx_queue_mut().pop_next().is_none(),
        "a multicast echo request must not raise a reply"
    );
}

#[test]
fn receive_one_drops_replayed_multicast_after_first_delivery() {
    let mut mac = make_mac();
    let _local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_key = *remote.public_key();
    let group_key = GroupKey([0x5A; 32]);
    let group_hint = mac.crypto().derive_group_hint(&group_key);
    mac.add_peer(peer_key).unwrap();
    mac.add_group(group_key).unwrap();

    let derived = mac.crypto().derive_group_keys(&group_key);
    let keys = PairwiseKeys {
        k_enc: derived.k_enc,
        k_mic: derived.k_mic,
    };
    mac.radio_mut()
        .queue_received_multicast(&remote, group_hint, &keys, b"group");
    mac.radio_mut()
        .queue_received_multicast(&remote, group_hint, &keys, b"group");

    let mut deliveries = 0;
    assert!(
        block_on(mac.receive_one(|_, event| {
            if is_received_type(&event, PacketType::Multicast) {
                deliveries += 1;
            }
        }))
        .unwrap()
    );

    assert!(
        !block_on(mac.receive_one(|_, event| {
            if is_received_type(&event, PacketType::Multicast) {
                deliveries += 1;
            }
        }))
        .unwrap()
    );

    assert_eq!(deliveries, 1);
}

#[test]
fn receive_one_ignores_multicast_for_unknown_group() {
    let mut mac = make_mac();
    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_key = *remote.public_key();
    let group_key = GroupKey([0x5A; 32]);
    let group_hint = mac.crypto().derive_group_hint(&group_key);
    let derived = mac.crypto().derive_group_keys(&group_key);
    let keys = PairwiseKeys {
        k_enc: derived.k_enc,
        k_mic: derived.k_mic,
    };
    mac.add_peer(peer_key).unwrap();
    mac.radio_mut()
        .queue_received_multicast(&remote, group_hint, &keys, b"group");

    let mut seen = false;
    let handled = block_on(mac.receive_one(|_, event| {
        if is_received_type(&event, PacketType::Multicast) {
            seen = true;
        }
    }))
    .unwrap();

    assert!(!handled);
    assert!(!seen);
}

#[test]
fn receive_one_multicast_with_full_registry_still_delivers_unknown_sender() {
    let mut mac = make_small_peer_mac::<1>();
    let _local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let known_peer = test_pubkey(0xCD);
    let _peer_id = mac.add_peer(known_peer).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let group_key = GroupKey([0x5A; 32]);
    let group_hint = mac.crypto().derive_group_hint(&group_key);
    mac.add_group(group_key).unwrap();

    let derived = mac.crypto().derive_group_keys(&group_key);
    let keys = PairwiseKeys {
        k_enc: derived.k_enc,
        k_mic: derived.k_mic,
    };
    mac.radio_mut()
        .queue_received_multicast(&remote, group_hint, &keys, b"group");

    let mut seen = None;
    let handled = block_on(mac.receive_one(|identity, event| {
        if let Some(packet) = received_of_type(&event, PacketType::Multicast) {
            seen = Some((
                identity,
                packet.from_key(),
                packet.from_hint(),
                packet.payload_bytes().to_vec(),
            ));
        }
    }))
    .unwrap();

    assert!(handled);
    assert_eq!(
        seen,
        Some((
            LocalIdentityId(0),
            Some(*remote.public_key()),
            Some(remote.public_key().hint()),
            b"group".to_vec(),
        ))
    );
    assert_eq!(
        mac.peer_registry().get(PeerId(0)).unwrap().public_key,
        known_peer
    );
}

#[test]
fn receive_one_learns_trace_route_as_return_source_route_for_unicast_sender() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_key = *remote.public_key();
    let peer_id = mac.add_peer(peer_key).unwrap();
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    mac.install_pairwise_keys(local_id, peer_id, keys.clone())
        .unwrap();
    let dst_hint = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();
    let trace = [RepeaterHint([0x01, 0x02]), RepeaterHint([0x03, 0x04])];

    mac.radio_mut().queue_received_unicast_with_route(
        &remote,
        &keys,
        &dst_hint,
        b"hello",
        false,
        7,
        None,
        Some(&trace),
        None,
    );

    let handled = block_on(mac.receive_one(|_, _| {})).unwrap();

    assert!(handled);
    assert_eq!(
        mac.peer_registry().get(peer_id).unwrap().route,
        Some(CachedRoute::Source(
            heapless::Vec::from_slice(&[RepeaterHint([0x01, 0x02]), RepeaterHint([0x03, 0x04])])
                .unwrap()
        ))
    );
}

#[test]
fn empty_trace_route_learns_a_direct_peer_and_originates_no_source_route_option() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_key = *remote.public_key();
    let peer_id = mac.add_peer(peer_key).unwrap();
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    mac.install_pairwise_keys(local_id, peer_id, keys.clone())
        .unwrap();
    let dst_hint = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();

    // A trace-route option that accumulated no hints: the packet arrived
    // without traversing a repeater.
    mac.radio_mut().queue_received_unicast_with_route(
        &remote,
        &keys,
        &dst_hint,
        b"hello",
        false,
        7,
        None,
        Some(&[]),
        None,
    );
    assert!(block_on(mac.receive_one(|_, _| {})).unwrap());

    // That is a direct neighbour, not a zero-hop source route.
    assert_eq!(
        mac.peer_registry().get(peer_id).unwrap().route,
        Some(CachedRoute::Direct),
    );

    // So the reply must not carry a SourceRoute option at all. Only a
    // repeater consuming the final hint may leave an empty one behind.
    let options = SendOptions::default();
    let _ = block_on(mac.send_unicast(local_id, &peer_key, b"reply", &options)).unwrap();
    let queued = mac.tx_queue_mut().pop_next().expect("queued unicast");
    let header = PacketHeader::parse(queued.frame.as_slice()).unwrap();
    for entry in iter_options(queued.frame.as_slice(), header.options_range.clone()) {
        let (number, value) = entry.unwrap();
        assert_ne!(
            OptionNumber::from(number),
            OptionNumber::SourceRoute,
            "originated an empty source route: {value:02x?}",
        );
    }
}

/// The form of an already-built frame's Trace option, if it carries one.
fn frame_trace_form(frame: &[u8]) -> Option<TraceForm> {
    let header = PacketHeader::parse(frame).unwrap();
    ParsedOptions::extract(frame, header.options_range.clone())
        .unwrap()
        .trace(frame)
        .map(|trace| trace.form())
}

/// Whether an already-built frame carries a Trace option.
fn frame_has_trace(frame: &[u8]) -> bool {
    frame_trace_form(frame).is_some()
}

/// A peer nothing is known about is reached by flooding, and the flood is
/// what discovers the path—so the frame records it whether or not the
/// application asked.
#[test]
fn unicast_to_an_unrouted_peer_carries_a_trace_route_unasked() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let peer_key = test_pubkey(0xAB);
    let peer_id = mac.add_peer(peer_key).unwrap();
    mac.install_pairwise_keys(
        local_id,
        peer_id,
        PairwiseKeys {
            k_enc: [1; 32],
            k_mic: [2; 32],
        },
    )
    .unwrap();

    let _ =
        block_on(mac.send_unicast(local_id, &peer_key, b"hi", &SendOptions::default())).unwrap();

    let queued = mac.tx_queue_mut().pop_next().expect("queued unicast");
    assert!(frame_has_trace(queued.frame.as_slice()));
}

/// A flood distance says roughly how far away the peer is, not which
/// repeaters to go through. The trace stays on until a precise route replaces
/// the estimate.
#[test]
fn unicast_to_a_flood_distance_peer_still_carries_a_trace_route() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let peer_key = test_pubkey(0xAB);
    let peer_id = mac.add_peer(peer_key).unwrap();
    mac.install_pairwise_keys(
        local_id,
        peer_id,
        PairwiseKeys {
            k_enc: [1; 32],
            k_mic: [2; 32],
        },
    )
    .unwrap();
    mac.peer_registry_mut().update_route(
        peer_id,
        CachedRoute::Flood {
            flood_hops: 2,
            regions: umsh_core::RegionList::new(),
        },
    );

    let _ =
        block_on(mac.send_unicast(local_id, &peer_key, b"hi", &SendOptions::default())).unwrap();

    let queued = mac.tx_queue_mut().pop_next().expect("queued unicast");
    assert!(frame_has_trace(queued.frame.as_slice()));
}

fn peer_with_source_route(mac: &mut TestMac) -> (LocalIdentityId, PublicKey, PeerId) {
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let peer_key = test_pubkey(0xAB);
    let peer_id = mac.add_peer(peer_key).unwrap();
    mac.install_pairwise_keys(
        local_id,
        peer_id,
        PairwiseKeys {
            k_enc: [1; 32],
            k_mic: [2; 32],
        },
    )
    .unwrap();
    mac.peer_registry_mut().update_route(
        peer_id,
        CachedRoute::Source(heapless::Vec::from_slice(&[RepeaterHint([0x01, 0x02])]).unwrap()),
    );
    (local_id, peer_key, peer_id)
}

fn next_send_traces(
    mac: &mut TestMac,
    local_id: LocalIdentityId,
    peer_key: &PublicKey,
    options: &SendOptions,
) -> bool {
    let _ = block_on(mac.send_unicast(local_id, peer_key, b"hi", options)).unwrap();
    let queued = mac.tx_queue_mut().pop_next().expect("queued unicast");
    frame_has_trace(queued.frame.as_slice())
}

/// A peer whose packets reach us without flooding holds a working path
/// here, so a trace on a packet to it would only re-record what both sides
/// already know—acknowledged or not, since the peer can route its ack.
#[test]
fn a_peer_recently_heard_unflooded_gets_no_trace_route() {
    let mut mac = make_mac();
    let (local_id, peer_key, peer_id) = peer_with_source_route(&mut mac);
    let now_ms = mac.clock().now_ms();
    mac.peer_registry_mut().note_arrival(peer_id, false, now_ms);

    assert!(!next_send_traces(
        &mut mac,
        local_id,
        &peer_key,
        &SendOptions::default()
    ));
    assert!(!next_send_traces(
        &mut mac,
        local_id,
        &peer_key,
        &SendOptions::default().with_ack_requested(true),
    ));
    // Still available on request: the automatic trace is a floor, not a cap.
    assert!(next_send_traces(
        &mut mac,
        local_id,
        &peer_key,
        &SendOptions::default().with_trace(),
    ));
}

/// A route followed for long enough without the peer reaching us unflooded
/// may no longer be one the peer can use back, and the next packet refreshes
/// it. That includes a route never vouched for at all.
#[test]
fn a_trace_route_refreshes_a_path_the_peer_has_not_used_lately() {
    let mut mac = make_mac();
    let (local_id, peer_key, peer_id) = peer_with_source_route(&mut mac);
    assert!(next_send_traces(
        &mut mac,
        local_id,
        &peer_key,
        &SendOptions::default()
    ));

    let now_ms = mac.clock().now_ms();
    mac.peer_registry_mut().note_arrival(peer_id, false, now_ms);
    // Arrivals are kept to the second.
    mac.clock()
        .advance_ms(crate::TRACE_ROUTE_REFRESH_MS - 1_000);
    assert!(!next_send_traces(
        &mut mac,
        local_id,
        &peer_key,
        &SendOptions::default()
    ));
    mac.clock().advance_ms(1_000);
    assert!(next_send_traces(
        &mut mac,
        local_id,
        &peer_key,
        &SendOptions::default()
    ));
}

/// The arrival clock is kept in wrapping seconds, so an arrival recorded
/// just before the count wraps still reads as recent just after it.
#[test]
fn an_unflooded_arrival_stays_recent_across_the_seconds_wrap() {
    let mut mac = make_mac();
    let (_, _, peer_id) = peer_with_source_route(&mut mac);
    let wrap_ms = (u64::from(u32::MAX) + 1) * 1000;
    let registry = mac.peer_registry_mut();
    registry.note_arrival(peer_id, false, wrap_ms - 3_000);
    let window = crate::TRACE_ROUTE_REFRESH_MS;
    assert!(registry.arrived_unflooded_within(peer_id, window, wrap_ms + 3_000));
    assert!(!registry.arrived_unflooded_within(peer_id, window, wrap_ms - 3_000 + window));
}

/// A packet that had to flood to reach us says its sender has no working
/// path here. The answer owes it a trace, and one trace settles the debt.
#[test]
fn a_flooded_arrival_owes_the_next_send_a_trace_route() {
    let mut mac = make_mac();
    let (local_id, peer_key, peer_id) = peer_with_source_route(&mut mac);
    let now_ms = mac.clock().now_ms();
    mac.peer_registry_mut().note_arrival(peer_id, false, now_ms);
    mac.peer_registry_mut().note_arrival(peer_id, true, now_ms);

    assert!(next_send_traces(
        &mut mac,
        local_id,
        &peer_key,
        &SendOptions::default()
    ));
    assert!(!next_send_traces(
        &mut mac,
        local_id,
        &peer_key,
        &SendOptions::default()
    ));
}

/// A trace route asks repeaters to record themselves. With no flood budget
/// and no source route nothing may forward the frame at all, so the option
/// would arrive as empty as it left—a byte spent on a question no one is in
/// a position to answer.
#[test]
fn unrepeatable_unicast_carries_no_trace_route_even_to_an_unrouted_peer() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let peer_key = test_pubkey(0xAB);
    let peer_id = mac.add_peer(peer_key).unwrap();
    mac.install_pairwise_keys(
        local_id,
        peer_id,
        PairwiseKeys {
            k_enc: [1; 32],
            k_mic: [2; 32],
        },
    )
    .unwrap();

    let _ = block_on(mac.send_unicast(
        local_id,
        &peer_key,
        b"hi",
        &SendOptions::default().no_flood(),
    ))
    .unwrap();

    let queued = mac.tx_queue_mut().pop_next().expect("queued unicast");
    assert!(!frame_has_trace(queued.frame.as_slice()));
}

/// A weak direct link earns the optional hop, and a repeater that carries
/// the ack over it answers the mirrored trace.
#[test]
fn mac_ack_to_a_weak_direct_peer_mirrors_trace_for_optional_hop() {
    let (mut mac, peer_id) = receive_traced_frame_from_a_direct_peer(-100);
    assert_eq!(
        mac.peer_registry().get(peer_id).unwrap().route,
        Some(CachedRoute::Direct)
    );
    let queued = mac.tx_queue_mut().pop_next().expect("queued mac ack");
    let header = PacketHeader::parse(queued.frame.as_slice()).unwrap();
    assert_eq!(header.fcf.packet_type(), PacketType::MacAck);
    assert_eq!(header.flood_hops, FloodHops::new(1, 0));
    assert!(frame_has_trace(queued.frame.as_slice()));
}

/// The same rule on the reply side, and the case that actually reaches the
/// air: a direct neighbor heard strongly earns no slack, so its ack carries
/// no flood budget and no source route, and mirroring a trace onto it would
/// put an unanswerable option on every acknowledgment.
#[test]
fn mac_ack_to_a_strong_direct_peer_carries_no_flood_hops_or_trace() {
    let (mut mac, _) = receive_traced_frame_from_a_direct_peer(-60);
    let queued = mac.tx_queue_mut().pop_next().expect("queued mac ack");
    let header = PacketHeader::parse(queued.frame.as_slice()).unwrap();
    assert_eq!(header.fcf.packet_type(), PacketType::MacAck);
    assert_eq!(header.flood_hops, None);
    assert!(!frame_has_trace(queued.frame.as_slice()));
}

/// A re-ack answers the same frame, so it carries the same 8-byte trailer;
/// the first ack evidently did not arrive, so the re-ack also carries the
/// slack a strong direct link would not earn.
fn assert_reack_keeps_the_trailer_and_adds_the_slack(original: &[u8], reack: &[u8]) {
    assert_eq!(reack[reack.len() - 8..], original[original.len() - 8..]);
    assert_eq!(PacketHeader::parse(original).unwrap().flood_hops, None);
    assert_eq!(
        PacketHeader::parse(reack).unwrap().flood_hops,
        FloodHops::new(1, 0)
    );
}

/// The sender retrying past the holdoff says the first ack never arrived,
/// so the re-ack keeps the hop a strong direct link would not earn.
#[test]
fn reack_of_a_retransmission_keeps_the_slack() {
    let (mut mac, _) = receive_traced_frame_from_a_direct_peer(-60);
    let first = mac.tx_queue_mut().pop_next().expect("queued mac ack");
    let header = PacketHeader::parse(first.frame.as_slice()).unwrap();
    assert_eq!(header.flood_hops, None);

    mac.clock().advance_ms(10_000);
    let local_id = LocalIdentityId(0);
    let remote = DummyIdentity::new([0xAB; 32]);
    let dst_hint = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();
    mac.radio_mut().queue_received_unicast_with_route(
        &remote,
        &PairwiseKeys {
            k_enc: [1; 32],
            k_mic: [2; 32],
        },
        &dst_hint,
        b"hello",
        true,
        7,
        Some((3, 0)),
        Some(&[]),
        None,
    );
    assert!(block_on(mac.receive_one(|_, _| {})).unwrap());
    let reack = mac.tx_queue_mut().pop_next().expect("queued re-ack");
    let header = PacketHeader::parse(reack.frame.as_slice()).unwrap();
    assert_eq!(header.fcf.packet_type(), PacketType::MacAck);
    assert_eq!(header.flood_hops, FloodHops::new(1, 0));
    assert!(frame_has_trace(reack.frame.as_slice()));
}

/// Receive an ack-requested unicast that was traced and flooded but arrived
/// with an empty trace, at `rssi_dbm`: a direct neighbor, which is what the
/// ack then has to route around.
fn receive_traced_frame_from_a_direct_peer(rssi_dbm: i16) -> (TestMac, PeerId) {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_key = *remote.public_key();
    let peer_id = mac.add_peer(peer_key).unwrap();
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    mac.install_pairwise_keys(local_id, peer_id, keys.clone())
        .unwrap();
    let dst_hint = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();

    mac.radio_mut().rx_rssi = rssi_dbm;
    mac.radio_mut().queue_received_unicast_with_route(
        &remote,
        &keys,
        &dst_hint,
        b"hello",
        true,
        7,
        Some((3, 0)),
        Some(&[]),
        None,
    );
    assert!(block_on(mac.receive_one(|_, _| {})).unwrap());
    (mac, peer_id)
}

/// The evidence an empty trace route used to carry, read off the frame's own
/// shape. Nothing gave a repeater permission to carry this, so the only way
/// it arrived is directly—which is what lets the trace come off the wire.
#[test]
fn a_frame_nothing_could_have_repeated_proves_a_direct_link() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_key = *remote.public_key();
    let peer_id = mac.add_peer(peer_key).unwrap();
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    mac.install_pairwise_keys(local_id, peer_id, keys.clone())
        .unwrap();
    let dst_hint = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();

    // No flood hops, no source route, and no trace route either.
    mac.radio_mut().queue_received_unicast_with_route(
        &remote, &keys, &dst_hint, b"hello", false, 7, None, None, None,
    );
    assert!(block_on(mac.receive_one(|_, _| {})).unwrap());

    assert_eq!(
        mac.peer_registry().get(peer_id).unwrap().route,
        Some(CachedRoute::Direct)
    );
}

/// The direct observation still permits a traced one-hop return backstop.
#[test]
fn unicast_to_a_directly_heard_peer_traces_optional_hop() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let peer_key = test_pubkey(0xAB);
    let peer_id = mac.add_peer(peer_key).unwrap();
    mac.install_pairwise_keys(
        local_id,
        peer_id,
        PairwiseKeys {
            k_enc: [1; 32],
            k_mic: [2; 32],
        },
    )
    .unwrap();
    mac.peer_registry_mut()
        .update_route(peer_id, CachedRoute::Direct);

    let _ =
        block_on(mac.send_unicast(local_id, &peer_key, b"hi", &SendOptions::default())).unwrap();

    let queued = mac.tx_queue_mut().pop_next().expect("queued unicast");
    assert!(frame_has_trace(queued.frame.as_slice()));
}

/// Explicitly disabling forwarding still drops the unfillable trace.
#[test]
fn requested_trace_options_are_dropped_on_an_unrepeatable_unicast() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let peer_key = test_pubkey(0xAB);
    let peer_id = mac.add_peer(peer_key).unwrap();
    mac.install_pairwise_keys(
        local_id,
        peer_id,
        PairwiseKeys {
            k_enc: [1; 32],
            k_mic: [2; 32],
        },
    )
    .unwrap();
    mac.peer_registry_mut()
        .update_route(peer_id, CachedRoute::Direct);

    let _ = block_on(mac.send_unicast(
        local_id,
        &peer_key,
        b"hi",
        &SendOptions::default().with_trace().no_flood(),
    ))
    .unwrap();

    let queued = mac.tx_queue_mut().pop_next().expect("queued unicast");
    let frame = queued.frame.as_slice();
    let header = PacketHeader::parse(frame).unwrap();
    assert!(header.flood_hops.is_none(), "expected no flood-hop field");
    assert!(!frame_has_trace(frame));
}

/// The same rule where the caller, not the route cache, empties the frame: a
/// broadcast that no repeater may carry records no path either.
#[test]
fn requested_trace_options_are_dropped_on_an_unrepeatable_broadcast() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();

    mac.queue_broadcast(
        local_id,
        b"hi",
        &SendOptions::default().no_flood().with_trace(),
    )
    .unwrap();

    let queued = mac.tx_queue_mut().pop_next().expect("queued broadcast");
    let frame = queued.frame.as_slice();
    assert!(!frame_has_trace(frame));

    // A flood budget is what makes the trace worth carrying, and it brings
    // it back, ready for each hop's signal.
    mac.queue_broadcast(
        local_id,
        b"hi",
        &SendOptions::default().with_flood_hops(3).with_trace(),
    )
    .unwrap();

    let queued = mac.tx_queue_mut().pop_next().expect("queued broadcast");
    let frame = queued.frame.as_slice();
    assert_eq!(frame_trace_form(frame), Some(TraceForm::Signal));
}

/// An ack answers the frame it acknowledges. A frame that had to flood here
/// says its sender holds no working path to us, so the ack traces whatever
/// the frame carried; otherwise it mirrors the frame's trace.
#[test]
fn mac_ack_traces_when_the_frame_it_acknowledges_traced_or_flooded() {
    for (sender_traced, flood_hops, expected) in [
        (true, None, true),
        (false, None, false),
        (false, Some((1, 2)), true),
    ] {
        let mut mac = make_mac();
        let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
        let remote = DummyIdentity::new([0xAB; 32]);
        let peer_key = *remote.public_key();
        let peer_id = mac.add_peer(peer_key).unwrap();
        let keys = PairwiseKeys {
            k_enc: [1; 32],
            k_mic: [2; 32],
        };
        mac.install_pairwise_keys(local_id, peer_id, keys.clone())
            .unwrap();
        let dst_hint = mac
            .identity(local_id)
            .unwrap()
            .identity()
            .public_key()
            .hint();
        let trace = [RepeaterHint([0x01, 0x02])];

        mac.radio_mut().queue_received_unicast_with_route(
            &remote,
            &keys,
            &dst_hint,
            b"hello",
            true,
            7,
            flood_hops,
            sender_traced.then_some(trace.as_slice()),
            None,
        );
        assert!(block_on(mac.receive_one(|_, _| {})).unwrap());

        let queued = mac.tx_queue_mut().pop_next().expect("queued mac ack");
        let header = PacketHeader::parse(queued.frame.as_slice()).unwrap();
        assert_eq!(header.fcf.packet_type(), PacketType::MacAck);
        assert_eq!(
            frame_has_trace(queued.frame.as_slice()),
            expected,
            "sender_traced={sender_traced} flood_hops={flood_hops:?}",
        );
    }
}

/// A copy of a frame already taken authenticates its sender but not itself:
/// anyone who heard the original can send it again with a path of their
/// choosing, since no MIC covers what repeaters rewrite. It earns a re-ack,
/// and teaches no route.
#[test]
fn a_replayed_frame_teaches_no_route() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_key = *remote.public_key();
    let peer_id = mac.add_peer(peer_key).unwrap();
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    mac.install_pairwise_keys(local_id, peer_id, keys.clone())
        .unwrap();
    let dst_hint = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();

    // First attempt: source-routed, so it arrives with its hints consumed and
    // nothing on it describes the way back.
    mac.radio_mut().queue_received_unicast_with_route(
        &remote,
        &keys,
        &dst_hint,
        b"hello",
        true,
        7,
        None,
        None,
        Some(&[]),
    );
    assert!(block_on(mac.receive_one(|_, _| {})).unwrap());
    let queued = mac.tx_queue_mut().pop_next().expect("queued mac ack");
    assert!(
        ParsedOptions::extract(
            queued.frame.as_slice(),
            PacketHeader::parse(queued.frame.as_slice())
                .unwrap()
                .options_range,
        )
        .unwrap()
        .source_route
        .is_none(),
        "nothing was known to route the first ack by",
    );
    assert_eq!(mac.peer_registry().get(peer_id).unwrap().route, None);

    // Past the re-ack holdoff, the frame comes again—flooding, with a trace
    // naming repeaters of an observer's choosing. Same counter, same MIC:
    // the rewritten options are dynamic and excluded from the associated
    // data, so nothing tells this copy from a retry of the sender's.
    mac.clock().advance_ms(60_000);
    let trace = [RepeaterHint([0x01, 0x02]), RepeaterHint([0x03, 0x04])];
    mac.radio_mut().queue_received_unicast_with_route(
        &remote,
        &keys,
        &dst_hint,
        b"hello",
        true,
        7,
        Some((3, 2)),
        Some(trace.as_slice()),
        None,
    );
    assert!(block_on(mac.receive_one(|_, _| {})).unwrap());

    assert_eq!(
        mac.peer_registry().get(peer_id).unwrap().route,
        None,
        "a duplicate's trace is anyone's to write",
    );
    let queued = mac.tx_queue_mut().pop_next().expect("queued re-ack");
    let header = PacketHeader::parse(queued.frame.as_slice()).unwrap();
    assert_eq!(header.fcf.packet_type(), PacketType::MacAck);
    let options = ParsedOptions::extract(queued.frame.as_slice(), header.options_range).unwrap();
    assert!(
        options.source_route.is_none(),
        "the re-ack follows no path the duplicate offered",
    );
}

/// An ack-only exchange produces exactly one packet back from the peer. If
/// its trace is discarded, a sender that never receives application traffic
/// from that peer never learns a route to it.
#[test]
fn trace_route_on_a_mac_ack_teaches_the_sender_the_way_back() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let peer_key = test_pubkey(0xAB);
    let peer_id = mac.add_peer(peer_key).unwrap();
    mac.install_pairwise_keys(
        local_id,
        peer_id,
        PairwiseKeys {
            k_enc: [1; 32],
            k_mic: [2; 32],
        },
    )
    .unwrap();

    let receipt = mac
        .queue_unicast(
            local_id,
            &peer_key,
            b"hello",
            &SendOptions::default().with_ack_requested(true).no_flood(),
        )
        .unwrap()
        .unwrap();
    let ack_trailer = mac.ack_trailer_for_test(local_id, &receipt);
    let trace = [RepeaterHint([0x01, 0x02]), RepeaterHint([0x03, 0x04])];
    mac.radio_mut()
        .queue_received_mac_ack_with_trace(ack_trailer, &trace);

    assert!(block_on(mac.receive_one(|_, _| {})).unwrap());

    assert_eq!(
        mac.peer_registry().get(peer_id).unwrap().route,
        Some(CachedRoute::Source(
            heapless::Vec::from_slice(&trace).unwrap()
        ))
    );
}

#[test]
fn explicitly_empty_source_route_is_not_put_on_the_wire() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_key = *remote.public_key();
    let peer_id = mac.add_peer(peer_key).unwrap();
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    mac.install_pairwise_keys(local_id, peer_id, keys.clone())
        .unwrap();

    let options = SendOptions {
        source_route: Some(heapless::Vec::new()),
        ..SendOptions::default()
    };
    let _ = block_on(mac.send_unicast(local_id, &peer_key, b"hi", &options)).unwrap();

    let queued = mac.tx_queue_mut().pop_next().expect("queued unicast");
    let header = PacketHeader::parse(queued.frame.as_slice()).unwrap();
    for entry in iter_options(queued.frame.as_slice(), header.options_range.clone()) {
        let (number, _) = entry.unwrap();
        assert_ne!(OptionNumber::from(number), OptionNumber::SourceRoute);
    }
}

#[test]
fn send_unicast_uses_cached_source_route_when_present() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_key = *remote.public_key();
    let peer_id = mac.add_peer(peer_key).unwrap();
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    mac.install_pairwise_keys(local_id, peer_id, keys.clone())
        .unwrap();
    let dst_hint = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();
    let trace = [RepeaterHint([0x01, 0x02]), RepeaterHint([0x03, 0x04])];

    mac.radio_mut().queue_received_unicast_with_route(
        &remote,
        &keys,
        &dst_hint,
        b"hello",
        false,
        7,
        None,
        Some(&trace),
        None,
    );
    assert!(block_on(mac.receive_one(|_, _| {})).unwrap());

    let options = SendOptions::default();
    let _ = block_on(mac.send_unicast(local_id, &peer_key, b"reply", &options)).unwrap();

    let queued = mac.tx_queue_mut().pop_next().expect("queued unicast");
    let header = PacketHeader::parse(queued.frame.as_slice()).unwrap();
    let mut source_route = std::vec::Vec::<[u8; 2]>::new();
    for entry in iter_options(queued.frame.as_slice(), header.options_range.clone()) {
        let (number, value) = entry.unwrap();
        if OptionNumber::from(number) != OptionNumber::SourceRoute {
            continue;
        }
        for chunk in value.as_chunks::<2>().0 {
            source_route.push(*chunk);
        }
    }

    assert_eq!(source_route.as_slice(), &[[0x01, 0x02], [0x03, 0x04]]);
    // The route spends no flood budget at all, so the wide first-contact
    // default collapses to the slack past the route's end—and with no slack
    // to spend, the field is left off the frame entirely.
    assert_eq!(
        header.flood_hops.map(|hops| hops.remaining()),
        ESTABLISHED_ROUTE_SLACK_FIELD
    );
}

/// A Trace value naming `trace`, nearest first, without signal: the
/// hints-only form, or the empty value an originator sends when no repeater
/// carried the frame.
fn encode_trace(trace: &[RepeaterHint]) -> ([u8; 31], usize) {
    let mut encoded = [0u8; 31];
    if trace.is_empty() {
        return (encoded, 0);
    }
    encoded[0] = 0xFE;
    for (at, hint) in trace.iter().enumerate() {
        encoded[1 + 2 * at..3 + 2 * at].copy_from_slice(&hint.0);
    }
    (encoded, 1 + 2 * trace.len())
}

/// A Trace value with signal: one record per hop of `trace`, nearest first,
/// each carrying the signal paired with it in `signals`.
fn encode_signal_trace(trace: &[RepeaterHint], signals: &[HopSignal]) -> ([u8; 60], usize) {
    assert_eq!(trace.len(), signals.len(), "one signal per traced hop");
    let mut encoded = [0u8; 60];
    for (at, (hint, signal)) in trace.iter().zip(signals).enumerate() {
        let record = TraceRecord {
            hint: *hint,
            signal: *signal,
        };
        encoded[4 * at..4 * at + 4].copy_from_slice(&record.to_bytes());
    }
    (encoded, 4 * trace.len())
}

/// The signals for SNR readings in centibels, nearest first. The RSSI in
/// each is a weak reading, so the route's last hop earns its slack; route
/// scoring ignores it.
fn snr_signals(snr_centibels: &[i16]) -> std::vec::Vec<HopSignal> {
    snr_centibels
        .iter()
        .map(|snr| HopSignal::new(-100, *snr))
        .collect()
}

/// The `FHOPS_REM` a send narrowed to the established-route slack carries.
///
/// Zero slack is not `Some(0)`: a field granting no forward says nothing a
/// missing field does not, so the send leaves it off.
const ESTABLISHED_ROUTE_SLACK_FIELD: Option<u8> = if ESTABLISHED_ROUTE_EXTRA_FLOOD_HOPS > 0 {
    Some(ESTABLISHED_ROUTE_EXTRA_FLOOD_HOPS)
} else {
    None
};

/// Build a MAC with one local identity and one keyed peer, returning the
/// pieces the flood-budget tests need.
fn mac_with_keyed_peer() -> (TestMac, LocalIdentityId, PublicKey, PeerId) {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let peer_key = test_pubkey(0xAB);
    let peer_id = mac.add_peer(peer_key).unwrap();
    mac.install_pairwise_keys(
        local_id,
        peer_id,
        PairwiseKeys {
            k_enc: [1; 32],
            k_mic: [2; 32],
        },
    )
    .unwrap();
    (mac, local_id, peer_key, peer_id)
}

/// Send one unicast with `options` and report the `FHOPS_REM` it went out with.
fn queued_unicast_flood_hops(
    mac: &mut TestMac,
    local_id: LocalIdentityId,
    peer_key: &PublicKey,
    options: &SendOptions,
) -> Option<u8> {
    block_on(mac.send_unicast(local_id, peer_key, b"payload", options)).unwrap();
    let queued = mac.tx_queue_mut().pop_next().expect("queued unicast");
    let header = PacketHeader::parse(queued.frame.as_slice()).unwrap();
    header.flood_hops.map(|hops| hops.remaining())
}

#[test]
fn send_unicast_floods_at_full_budget_without_a_cached_route() {
    let (mut mac, local_id, peer_key, _) = mac_with_keyed_peer();

    let hops = queued_unicast_flood_hops(&mut mac, local_id, &peer_key, &SendOptions::default());

    assert_eq!(hops, Some(5));
}

#[test]
fn send_unicast_clamps_an_unencodable_flood_request_to_the_nibble_maximum() {
    let (mut mac, local_id, peer_key, _) = mac_with_keyed_peer();

    let hops = queued_unicast_flood_hops(
        &mut mac,
        local_id,
        &peer_key,
        &SendOptions::default().with_flood_hops(30),
    );

    // Without the clamp the builder drops the field outright, turning a
    // request to flood further into no flooding at all.
    assert_eq!(hops, Some(MAX_FLOOD_HOPS));
}

#[test]
fn send_unicast_narrows_flood_hops_to_the_slack_for_a_direct_peer() {
    let (mut mac, local_id, peer_key, peer_id) = mac_with_keyed_peer();
    mac.peer_registry_mut()
        .update_route(peer_id, CachedRoute::Direct);

    let hops = queued_unicast_flood_hops(&mut mac, local_id, &peer_key, &SendOptions::default());

    assert_eq!(hops, ESTABLISHED_ROUTE_SLACK_FIELD);
}

#[test]
fn send_unicast_narrows_flood_hops_to_the_learned_flood_distance() {
    let (mut mac, local_id, peer_key, peer_id) = mac_with_keyed_peer();
    mac.peer_registry_mut().update_route(
        peer_id,
        CachedRoute::Flood {
            flood_hops: 2,
            regions: umsh_core::RegionList::new(),
        },
    );

    let hops = queued_unicast_flood_hops(&mut mac, local_id, &peer_key, &SendOptions::default());

    assert_eq!(hops, Some(2 + ESTABLISHED_ROUTE_EXTRA_FLOOD_HOPS));
}

#[test]
fn send_unicast_treats_a_peer_heard_at_zero_hops_as_direct() {
    let (mut mac, local_id, peer_key, peer_id) = mac_with_keyed_peer();
    mac.peer_registry_mut().update_route(
        peer_id,
        CachedRoute::Flood {
            flood_hops: 0,
            regions: umsh_core::RegionList::new(),
        },
    );

    let hops = queued_unicast_flood_hops(&mut mac, local_id, &peer_key, &SendOptions::default());

    assert_eq!(hops, ESTABLISHED_ROUTE_SLACK_FIELD);
}

#[test]
fn send_unicast_never_raises_flood_hops_above_the_requested_budget() {
    let (mut mac, local_id, peer_key, peer_id) = mac_with_keyed_peer();
    mac.peer_registry_mut().update_route(
        peer_id,
        CachedRoute::Flood {
            flood_hops: 9,
            regions: umsh_core::RegionList::new(),
        },
    );

    let hops = queued_unicast_flood_hops(
        &mut mac,
        local_id,
        &peer_key,
        &SendOptions::default().with_flood_hops(3),
    );

    assert_eq!(hops, Some(3));
}

#[test]
fn send_unicast_keeps_flooding_disabled_for_a_routed_peer() {
    let (mut mac, local_id, peer_key, peer_id) = mac_with_keyed_peer();
    mac.peer_registry_mut().update_route(
        peer_id,
        CachedRoute::Flood {
            flood_hops: 2,
            regions: umsh_core::RegionList::new(),
        },
    );

    let hops = queued_unicast_flood_hops(
        &mut mac,
        local_id,
        &peer_key,
        &SendOptions::default().no_flood(),
    );

    assert_eq!(hops, None);
}

/// The flood hops a unicast goes out with to a peer this node has heard
/// once, as `trace` and the RSSI each of its hops heard (nearest first)
/// describe. An empty trace is the peer heard directly, at
/// `rssi_dbm`.
fn flood_hops_after_hearing(
    rssi_dbm: i16,
    trace: &[RepeaterHint],
    signal_rssi_dbm: &[i16],
    mobile: bool,
) -> Option<u8> {
    let signal: std::vec::Vec<HopSignal> = signal_rssi_dbm
        .iter()
        .map(|rssi| HopSignal::new(*rssi, 0))
        .collect();
    let (value, len) = encode_signal_trace(trace, &signal);
    let (mut mac, local_id, peer_key, _) = hear_once(rssi_dbm, &value[..len], mobile);
    queued_unicast_flood_hops(&mut mac, local_id, &peer_key, &SendOptions::default())
}

/// A MAC that has heard one flooded unicast from its peer, at `rssi_dbm`,
/// carrying the Trace value `trace`.
fn hear_once(
    rssi_dbm: i16,
    trace: &[u8],
    mobile: bool,
) -> (TestMac, LocalIdentityId, PublicKey, PeerId) {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_key = *remote.public_key();
    let peer_id = mac.add_peer(peer_key).unwrap();
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    mac.install_pairwise_keys(local_id, peer_id, keys.clone())
        .unwrap();
    assert!(mac.peer_registry_mut().set_mobile(peer_id, mobile));
    let dst = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();
    mac.radio_mut().rx_rssi = rssi_dbm;
    mac.radio_mut()
        .queue_received_traced_unicast_with_value(&remote, &keys, &dst, 7, trace);
    assert!(block_on(mac.receive_one(|_, _| {})).unwrap());
    (mac, local_id, peer_key, peer_id)
}

#[test]
fn a_direct_peer_earns_slack_only_when_heard_weakly_or_mobile() {
    for (rssi_dbm, mobile, expected) in [
        (-60, false, None),
        (-80, false, None),
        (-95, false, None),
        (-100, false, Some(1)),
        // A peer heard strongly is close enough not to have wandered off.
        (-60, true, None),
        (-80, true, Some(1)),
    ] {
        assert_eq!(
            flood_hops_after_hearing(rssi_dbm, &[], &[], mobile),
            expected,
            "rssi={rssi_dbm} mobile={mobile}"
        );
    }
}

#[test]
fn a_routed_peer_earns_slack_past_a_weak_last_hop_or_when_mobile() {
    let trace = [RepeaterHint([1, 1]), RepeaterHint([2, 2])];
    // The last entry is how the first repeater heard the peer.
    for (last_hop_dbm, mobile, expected) in [
        (-60, false, None),
        (-90, false, None),
        (-100, false, Some(1)),
        (-60, true, Some(1)),
    ] {
        assert_eq!(
            flood_hops_after_hearing(-50, &trace, &[-50, last_hop_dbm], mobile),
            expected,
            "last hop={last_hop_dbm} mobile={mobile}"
        );
    }
}

/// A trace that kept its hints but not its signal—the hints-only form—still
/// teaches the route, but no hop on it was measured, so its last hop earns
/// slack.
#[test]
fn a_routed_peer_heard_through_a_hints_only_trace_earns_slack() {
    let trace = [RepeaterHint([1, 1]), RepeaterHint([2, 2])];
    let (value, len) = encode_trace(&trace);
    let (mut mac, local_id, peer_key, peer_id) = hear_once(-50, &value[..len], false);
    assert_eq!(
        mac.peer_registry().get(peer_id).unwrap().route,
        Some(CachedRoute::Source(
            heapless::Vec::from_slice(&trace).unwrap()
        ))
    );
    assert_eq!(
        queued_unicast_flood_hops(&mut mac, local_id, &peer_key, &SendOptions::default()),
        Some(1)
    );
}

/// A truncated trace names only the newest hops, not a path back to the
/// sender, so no source route is learned from it.
#[test]
fn a_truncated_trace_teaches_no_source_route() {
    let (mac, _, _, peer_id) = hear_once(-50, &[0xFF, 1, 1, 2, 2], false);
    let route = mac.peer_registry().get(peer_id).unwrap().route.clone();
    assert!(
        !matches!(route, Some(CachedRoute::Source(_))),
        "learned {route:?} from a truncated trace"
    );
}

#[test]
fn a_source_route_chosen_for_one_send_carries_no_slack() {
    let (mut mac, local_id, peer_key, peer_id) = mac_with_keyed_peer();
    mac.peer_registry_mut()
        .update_route(peer_id, CachedRoute::Direct);

    let options = SendOptions::default()
        .try_with_source_route(&[RepeaterHint([1, 1])])
        .unwrap();
    let hops = queued_unicast_flood_hops(&mut mac, local_id, &peer_key, &options);

    assert_eq!(hops, None);
}

/// The group key proves only membership: any member can name a peer as an
/// unsigned multicast's source. Such a frame is delivered, but teaches no
/// route to the peer it names—neither a flood distance nor, with no flood
/// budget at all, a direct neighbor.
#[test]
fn an_unsigned_multicast_teaches_no_route() {
    for flood in [Some((4, 2)), None] {
        let mut mac = make_mac();
        let _local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
        let remote = DummyIdentity::new([0xAB; 32]);
        let peer_key = *remote.public_key();
        let peer_id = mac.add_peer(peer_key).unwrap();
        let group_key = GroupKey([0x5A; 32]);
        let group_hint = mac.crypto().derive_group_hint(&group_key);
        mac.add_group(group_key).unwrap();

        let derived = mac.crypto().derive_group_keys(&group_key);
        let keys = PairwiseKeys {
            k_enc: derived.k_enc,
            k_mic: derived.k_mic,
        };
        mac.radio_mut()
            .queue_received_multicast_with_flood(&remote, group_hint, &keys, b"group", flood);

        let handled = block_on(mac.receive_one(|_, _| {})).unwrap();

        assert!(handled);
        let peer = mac.peer_registry().get(peer_id).unwrap();
        assert_eq!(peer.route, None, "flood={flood:?}");
    }
}

#[test]
fn receive_one_confirms_forwarded_send_when_same_frame_is_overheard() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let peer_key = test_pubkey(0xAB);
    let peer_id = mac.add_peer(peer_key).unwrap();
    mac.install_pairwise_keys(
        local_id,
        peer_id,
        PairwiseKeys {
            k_enc: [1; 32],
            k_mic: [2; 32],
        },
    )
    .unwrap();

    let route = [RepeaterHint([1, 2])];
    let options = SendOptions::default()
        .with_ack_requested(true)
        .try_with_source_route(&route)
        .unwrap();
    let receipt = mac
        .queue_unicast(local_id, &peer_key, b"hello", &options)
        .unwrap()
        .unwrap();
    let _ = block_on(mac.transmit_next(&mut |_, _| {})).unwrap();
    let original_frame = mac
        .identity(local_id)
        .unwrap()
        .pending_ack(&receipt)
        .unwrap()
        .resend
        .frame
        .clone();
    let forwarded_frame = rewrite_forwarded_fixture(original_frame.as_slice());
    mac.radio_mut()
        .queue_received_frame(forwarded_frame.as_slice());

    let handled = block_on(mac.receive_one(|_, _| {})).unwrap();

    assert!(handled);
    let pending = mac
        .identity(local_id)
        .unwrap()
        .pending_ack(&receipt)
        .unwrap();
    assert_eq!(pending.state, AckState::AwaitingAck);
}

#[test]
fn receive_one_repeater_forwards_source_routed_unicast_and_rewrites_options() {
    let mut mac = make_mac();
    mac.repeater_config_mut().mode = RepeaterMode::On;
    let repeater_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let repeater_hint = mac
        .identity(repeater_id)
        .unwrap()
        .identity()
        .public_key()
        .repeater_hint();

    let remote = DummyIdentity::new([0xAB; 32]);
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    let dst = umsh_core::NodeHint([0x77, 0x66, 0x55]);
    let trace = [RepeaterHint([0x33, 0x44])];
    let source_route = [repeater_hint, RepeaterHint([0x21, 0x22])];

    mac.radio_mut().queue_received_unicast_with_route(
        &remote,
        &keys,
        &dst,
        b"hello",
        false,
        7,
        None,
        Some(&trace),
        Some(&source_route),
    );

    let handled = block_on(mac.receive_one(|_, _| {})).unwrap();

    assert!(handled);
    let forwarded = mac.tx_queue_mut().pop_next().unwrap();
    assert_eq!(forwarded.priority, TxPriority::Forward);
    assert_eq!(forwarded.not_before_ms, 123);

    let header = PacketHeader::parse(forwarded.frame.as_slice()).unwrap();
    let mut seen_trace = None;
    let mut seen_source_route = None;
    for entry in iter_options(forwarded.frame.as_slice(), header.options_range.clone()) {
        let (number, value) = entry.unwrap();
        match OptionNumber::from(number) {
            OptionNumber::Trace => seen_trace = Some(value.to_vec()),
            OptionNumber::SourceRoute => seen_source_route = Some(value.to_vec()),
            _ => {}
        }
    }

    // A hints-only trace stays hints-only: the repeater prepends its hint.
    assert_eq!(
        seen_trace,
        Some(
            [
                &[0xFE][..],
                repeater_hint.0.as_slice(),
                trace[0].0.as_slice()
            ]
            .concat()
        )
    );
    assert_eq!(seen_source_route, Some(source_route[1].0.to_vec()));
}

#[test]
fn receive_one_repeater_forwards_source_routed_unicast_without_trace() {
    let mut repeater = make_mac();
    repeater.repeater_config_mut().mode = RepeaterMode::On;
    repeater
        .repeater_config_mut()
        .regions
        .push([0x78, 0x53])
        .unwrap();
    repeater.repeater_config_mut().default_region = Some([0x78, 0x53]);
    let repeater_id = repeater
        .add_identity(DummyIdentity::new([0x10; 32]))
        .unwrap();
    let repeater_hint = repeater
        .identity(repeater_id)
        .unwrap()
        .identity()
        .public_key()
        .repeater_hint();

    let mut destination = make_mac();
    let destination_identity = DummyIdentity::new([0x20; 32]);
    let dst_hint = destination_identity.public_key().hint();
    let destination_id = destination.add_identity(destination_identity).unwrap();

    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_key = *remote.public_key();
    let peer_id = destination.add_peer(peer_key).unwrap();
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    destination
        .install_pairwise_keys(destination_id, peer_id, keys.clone())
        .unwrap();

    let source_route = [repeater_hint];

    repeater.radio_mut().queue_received_unicast_with_route(
        &remote,
        &keys,
        &dst_hint,
        b"pfs-request-like-payload",
        true,
        7,
        Some((5, 0)),
        None,
        Some(&source_route),
    );

    let handled = block_on(repeater.receive_one(|_, _| {})).unwrap();
    assert!(handled);

    let forwarded = repeater.tx_queue_mut().pop_next().unwrap();
    let header = PacketHeader::parse(forwarded.frame.as_slice()).unwrap();
    let options =
        ParsedOptions::extract(forwarded.frame.as_slice(), header.options_range.clone()).unwrap();
    assert!(options.trace.is_none());
    assert_eq!(
        options.region, None,
        "a named hop forwards under the route, not under flood policy; the \
         first repeater to flood it tags the region"
    );
    assert_eq!(
        header
            .flood_hops
            .map(|hops| (hops.remaining(), hops.accumulated())),
        Some((5, 0)),
        "consuming the last source-route hint is still a source-routed hop \
         and must not spend flood budget"
    );
    assert!(
        options.source_route.is_some(),
        "final forwarded frame should preserve an empty source-route option: {:?}",
        options.source_route
    );
    let source_route_range = options.source_route.unwrap();
    assert_eq!(
        forwarded.frame[source_route_range].len(),
        0,
        "final forwarded frame should preserve source-route provenance with zero remaining hops"
    );

    destination
        .radio_mut()
        .queue_received_frame(forwarded.frame.as_slice());

    let mut seen = None;
    let delivered = block_on(destination.receive_one(|identity, event| {
        if let Some(packet) = received_of_type(&event, PacketType::Unicast) {
            seen = Some((
                identity,
                packet.from_key().unwrap(),
                packet.payload_bytes().to_vec(),
                packet.ack_requested(),
            ));
        }
    }))
    .unwrap();

    assert!(delivered);
    assert_eq!(
        seen,
        Some((
            destination_id,
            peer_key,
            b"pfs-request-like-payload".to_vec(),
            true,
        ))
    );
}

#[test]
fn receive_one_repeater_ignores_signal_thresholds_for_source_routed_hops() {
    let mut repeater = make_mac();
    repeater.repeater_config_mut().mode = RepeaterMode::On;
    repeater.repeater_config_mut().min_rssi = Some(10);
    repeater.repeater_config_mut().min_snr = Some(10);
    let repeater_id = repeater
        .add_identity(DummyIdentity::new([0x10; 32]))
        .unwrap();
    let repeater_hint = repeater
        .identity(repeater_id)
        .unwrap()
        .identity()
        .public_key()
        .repeater_hint();

    let remote = DummyIdentity::new([0xAB; 32]);
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    let dst = umsh_core::NodeHint([0x77, 0x66, 0x55]);
    let source_route = [repeater_hint, RepeaterHint([0x21, 0x22])];

    repeater.radio_mut().queue_received_unicast_with_thresholds(
        &remote,
        &keys,
        &dst,
        b"hello",
        false,
        7,
        None,
        None,
        Some(&source_route),
        Some(20),
        Some(20),
    );

    let handled = block_on(repeater.receive_one(|_, _| {})).unwrap();

    assert!(handled);
    let forwarded = repeater.tx_queue_mut().pop_next().unwrap();
    assert_eq!(forwarded.priority, TxPriority::Forward);
}

/// Being the last hint in the route is still being named. The hop that empties
/// the route is a source-routed hop like any other, so signal thresholds—a
/// flood-forwarding policy—do not gate it.
#[test]
fn receive_one_repeater_ignores_signal_thresholds_on_the_final_source_routed_hop() {
    let mut repeater = make_mac();
    repeater.repeater_config_mut().mode = RepeaterMode::On;
    repeater.repeater_config_mut().min_rssi = Some(10);
    repeater.repeater_config_mut().min_snr = Some(10);
    let repeater_id = repeater
        .add_identity(DummyIdentity::new([0x10; 32]))
        .unwrap();
    let repeater_hint = repeater
        .identity(repeater_id)
        .unwrap()
        .identity()
        .public_key()
        .repeater_hint();

    let remote = DummyIdentity::new([0xAB; 32]);
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    let dst = umsh_core::NodeHint([0x77, 0x66, 0x55]);
    let source_route = [repeater_hint];

    repeater.radio_mut().queue_received_unicast_with_thresholds(
        &remote,
        &keys,
        &dst,
        b"hello",
        false,
        7,
        Some((1, 0)),
        None,
        Some(&source_route),
        Some(20),
        Some(20),
    );

    let handled = block_on(repeater.receive_one(|_, _| {})).unwrap();

    assert!(handled);
    let forwarded = repeater.tx_queue_mut().pop_next().unwrap();
    assert_eq!(forwarded.priority, TxPriority::Forward);
}

/// Once the route is empty the packet is a flood packet, and the first repeater
/// to carry it that way is subject to the full flood policy.
#[test]
fn receive_one_repeater_applies_signal_thresholds_when_hybrid_route_enters_flooding() {
    let mut repeater = make_mac();
    repeater.repeater_config_mut().mode = RepeaterMode::On;
    repeater.repeater_config_mut().min_rssi = Some(10);
    repeater.repeater_config_mut().min_snr = Some(10);
    repeater
        .add_identity(DummyIdentity::new([0x10; 32]))
        .unwrap();

    let remote = DummyIdentity::new([0xAB; 32]);
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    let dst = umsh_core::NodeHint([0x77, 0x66, 0x55]);
    // An empty-but-present source route: the provenance an upstream repeater
    // leaves behind after consuming the final hint.
    let source_route: [RepeaterHint; 0] = [];

    repeater.radio_mut().queue_received_unicast_with_thresholds(
        &remote,
        &keys,
        &dst,
        b"hello",
        false,
        7,
        Some((1, 0)),
        None,
        Some(&source_route),
        Some(20),
        Some(20),
    );

    let handled = block_on(repeater.receive_one(|_, _| {})).unwrap();

    assert!(!handled);
    assert!(repeater.tx_queue_mut().pop_next().is_none());
}

#[test]
fn receive_one_repeater_forwards_source_routed_mac_ack() {
    let mut mac = make_mac();
    mac.repeater_config_mut().mode = RepeaterMode::On;
    let repeater_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let repeater_hint = mac
        .identity(repeater_id)
        .unwrap()
        .identity()
        .public_key()
        .repeater_hint();

    let mut buf = [0u8; 256];
    let frame = PacketBuilder::new(&mut buf)
        .mac_ack([0xA5; 8])
        .source_route(&[repeater_hint, RepeaterHint([0x21, 0x22])])
        .option(OptionNumber::Trace, &[0x33, 0x44, 90, 40])
        .build()
        .unwrap();

    mac.radio_mut().queue_received_frame(frame);

    let handled = block_on(mac.receive_one(|_, _| {})).unwrap();
    assert!(handled);

    let forwarded = mac.tx_queue_mut().pop_next().unwrap();
    let header = PacketHeader::parse(forwarded.frame.as_slice()).unwrap();
    assert_eq!(header.packet_type(), PacketType::MacAck);
    let options =
        ParsedOptions::extract(forwarded.frame.as_slice(), header.options_range.clone()).unwrap();
    let source_route = options
        .source_route
        .expect("forwarded MAC ACK should keep the remaining source route");
    assert_eq!(forwarded.frame[source_route].len(), 2);
}

#[test]
fn receive_one_repeater_flood_forwards_with_delay_and_decrements_hops() {
    let mut mac = make_mac();
    mac.repeater_config_mut().mode = RepeaterMode::On;
    let _repeater_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();

    let remote = DummyIdentity::new([0xAB; 32]);
    let group_key = GroupKey([0x5A; 32]);
    let group_hint = mac.crypto().derive_group_hint(&group_key);
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    mac.add_group(group_key).unwrap();

    mac.radio_mut().queue_received_multicast_with_flood(
        &remote,
        group_hint,
        &keys,
        b"group",
        Some((4, 2)),
    );

    let _ = block_on(mac.receive_one(|_, _| {})).unwrap();
    assert_eq!(mac.dup_cache().len(), 1);
    assert_eq!(mac.tx_queue().len(), 1);
    let forwarded = mac.tx_queue_mut().pop_next().unwrap();
    assert_eq!(forwarded.priority, TxPriority::Forward);
    // The dummy radio reports 0 dBm, so the signal term saturates and the
    // deterministic window sits at its maximum; only the jitter varies.
    assert!(forwarded.not_before_ms >= 123 + 50);
    assert!(forwarded.not_before_ms <= 123 + 60);
    assert_eq!(forwarded.forward_deferrals, 0);

    let header = PacketHeader::parse(forwarded.frame.as_slice()).unwrap();
    assert_eq!(header.flood_hops.unwrap(), FloodHops::new(3, 3).unwrap());
}

/// An `EMERGENCY` forward goes ahead of every other forward and of the
/// node's own traffic, and behind an immediate ACK.
#[test]
fn an_emergency_forward_is_served_after_acks_and_before_the_rest() {
    let mut queue = TxQueue::<8, 16>::new();
    let application = queue
        .enqueue(TxPriority::Application, &[1], None, None)
        .unwrap();
    let forward = queue
        .enqueue(TxPriority::Forward, &[2], None, None)
        .unwrap();
    let emergency = queue
        .enqueue(TxPriority::EmergencyForward, &[3], None, None)
        .unwrap();
    let ack = queue
        .enqueue(TxPriority::ImmediateAck, &[4], None, None)
        .unwrap();

    let order: std::vec::Vec<u32> =
        core::iter::from_fn(|| queue.pop_ready(0).map(|entry| entry.sequence)).collect();
    assert_eq!(order, [ack, emergency, forward, application]);
}

#[test]
fn receive_one_repeater_adds_ack_guard_to_flood_forward_of_ack_requested_packet() {
    for ack_requested in [true, false] {
        let mut mac = make_mac();
        {
            let repeater = mac.repeater_config_mut();
            repeater.mode = RepeaterMode::On;
            // Collapse the contention window and its jitter so the ACK
            // protection interval is the only delay component.
            repeater.flood_contention_min_window_percent = 0;
            repeater.flood_contention_max_window_percent = 0;
            repeater.flood_contention_jitter_percent = 0;
        }
        let _repeater_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();

        let remote = DummyIdentity::new([0xAB; 32]);
        let pairwise = PairwiseKeys {
            k_enc: [1; 32],
            k_mic: [2; 32],
        };
        let group_key = GroupKey([0x5A; 32]);
        let group_hint = mac.crypto().derive_group_hint(&group_key);
        mac.add_group(group_key).unwrap();
        let group_keys = mac
            .groups()
            .lookup_by_hint(&group_hint)
            .next()
            .unwrap()
            .derived
            .clone();

        let engine = CryptoEngine::new(DummyAes, DummySha);
        let group_unicast_keys = engine.derive_group_unicast_keys(&pairwise, &group_keys);
        let mut buf = [0u8; 256];
        let builder = PacketBuilder::new(&mut buf)
            .group_unicast(
                group_keys.group_hint,
                umsh_core::NodeHint([0x77, 0x66, 0x55]),
            )
            .source_full(remote.public_key())
            .frame_counter(13)
            .flood_hops(3);
        let builder = if ack_requested {
            builder.ack_requested()
        } else {
            builder
        };
        let mut packet = builder.payload(b"ping").build().unwrap();
        engine
            .seal_group_unicast_packet(&mut packet, &group_unicast_keys, &group_keys)
            .unwrap();

        mac.radio_mut().queue_received_frame(packet.as_bytes());
        let now_ms = mac.clock().now_ms();
        // `D_ack`, as the radio gives it: a quarter of its 100 ms frame.
        let guard_ms = u64::from(mac.radio().ack_timing().d_ack_ms);
        assert_eq!(guard_ms, 25);

        let handled = block_on(mac.receive_one(|_, _| {})).unwrap();
        assert!(handled);
        let forwarded = mac.tx_queue_mut().pop_next().unwrap();
        assert_eq!(forwarded.priority, TxPriority::Forward);
        if ack_requested {
            assert_eq!(forwarded.not_before_ms, now_ms + guard_ms);
        } else {
            assert_eq!(forwarded.not_before_ms, now_ms);
        }
    }
}

/// A device that shares its antenna with an attached host's stack sees
/// that stack's transmissions. Repeating one would put a frame back on
/// the air that this very antenna already sent, and the source address
/// is the host's, so the locally-originated check cannot catch it.
#[test]
fn repeater_does_not_repeat_what_its_own_antenna_transmitted() {
    let mut mac = make_mac();
    mac.repeater_config_mut().mode = RepeaterMode::On;
    let _repeater_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();

    let source = DummyIdentity::new([0xAB; 32]);
    let mut buf = [0u8; 256];
    let beacon = PacketBuilder::new(&mut buf)
        .broadcast()
        .source_full(source.public_key())
        .flood_hops(3)
        .build()
        .unwrap();
    let beacon: heapless::Vec<u8, 256> = beacon.iter().copied().collect();

    mac.radio_mut().rx_origin = RxOrigin::LocalTx;
    mac.radio_mut().queue_received_frame(beacon.as_slice());
    let _ = block_on(mac.receive_one(|_, _| {})).unwrap();
    assert!(
        mac.tx_queue_mut().pop_next().is_none(),
        "a frame this antenna already sent was repeated"
    );

    // A neighbor's repeat of that same frame arrives moments later. The
    // frame has been on the air from here once already, which is what
    // the seeded duplicate entry remembers.
    mac.radio_mut().rx_origin = RxOrigin::Air;
    mac.radio_mut().queue_received_frame(beacon.as_slice());
    let _ = block_on(mac.receive_one(|_, _| {})).unwrap();
    assert!(
        mac.tx_queue_mut().pop_next().is_none(),
        "a repeat of an already-aired frame was forwarded"
    );
}

/// A frame handed over a backhaul link is a frame nobody else heard, so
/// it is the repeater's alone to carry—and it arrived with nothing
/// measured, which the signal gates and the trace must both respect.
#[test]
fn repeater_forwards_a_backhauled_frame_without_inventing_measurements() {
    let mut mac = make_mac();
    {
        let repeater = mac.repeater_config_mut();
        repeater.mode = RepeaterMode::On;
        // Thresholds no wired frame could satisfy if they were applied.
        repeater.min_rssi = Some(-50);
        repeater.min_snr = Some(5);
    }
    let _repeater_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();

    let source = DummyIdentity::new([0xAB; 32]);
    let mut buf = [0u8; 256];
    let beacon = PacketBuilder::new(&mut buf)
        .broadcast()
        .source_full(source.public_key())
        .flood_hops(3)
        .trace()
        .build()
        .unwrap();
    let beacon: heapless::Vec<u8, 256> = beacon.iter().copied().collect();

    mac.radio_mut().rx_origin = RxOrigin::Backhaul;
    mac.radio_mut().queue_received_frame(beacon.as_slice());
    let _ = block_on(mac.receive_one(|_, _| {})).unwrap();

    let forwarded = mac
        .tx_queue_mut()
        .pop_next()
        .expect("a backhauled frame is the repeater's to carry");
    // Nobody else heard it, so there is no contention to stagger.
    assert_eq!(forwarded.not_before_ms, mac.clock().now_ms());

    let header = PacketHeader::parse(forwarded.frame.as_slice()).unwrap();
    let options =
        ParsedOptions::extract(forwarded.frame.as_slice(), header.options_range.clone()).unwrap();
    let entry = options
        .trace(forwarded.frame.as_slice())
        .and_then(|trace| trace.entries().next())
        .expect("the hop still owes the trace an entry");
    assert_eq!(
        entry.signal,
        Some(HopSignal::POINT_TO_POINT),
        "a wired hop must not publish a reading it never took"
    );
}

/// A beacon carries no body and no MIC, so every repetition from a node
/// hashes to the same duplicate key. Without an expiry the first one a
/// repeater forwards would be the last one it ever forwards.
#[test]
fn repeater_forwards_a_repeated_beacon_again_once_the_duplicate_entry_ages_out() {
    let mut mac = make_mac();
    mac.repeater_config_mut().mode = RepeaterMode::On;
    let _repeater_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();

    let source = DummyIdentity::new([0xAB; 32]);
    let mut buf = [0u8; 256];
    let beacon = PacketBuilder::new(&mut buf)
        .broadcast()
        .source_full(source.public_key())
        .flood_hops(3)
        .build()
        .unwrap();
    let beacon: heapless::Vec<u8, 256> = beacon.iter().copied().collect();

    mac.radio_mut().queue_received_frame(beacon.as_slice());
    assert!(block_on(mac.receive_one(|_, _| {})).unwrap());
    assert!(
        mac.tx_queue_mut().pop_next().is_some(),
        "the first sighting of a beacon is forwarded"
    );

    // The identical beacon inside the window is a repeat of one packet.
    mac.radio_mut().queue_received_frame(beacon.as_slice());
    let _ = block_on(mac.receive_one(|_, _| {})).unwrap();
    assert!(
        mac.tx_queue_mut().pop_next().is_none(),
        "a repeat inside the suppression window is not forwarded again"
    );

    mac.clock().advance_ms(crate::cache::DUP_CACHE_TTL_MS);

    mac.radio_mut().queue_received_frame(beacon.as_slice());
    assert!(block_on(mac.receive_one(|_, _| {})).unwrap());
    assert!(
        mac.tx_queue_mut().pop_next().is_some(),
        "the node is heard again once its entry has aged out"
    );
}

/// A destination re-acks on purpose when the sender retransmits, and the
/// re-ack is byte-identical. The ack's dup entry ages out on the short
/// ack clock so that deliberate duplicate is carried, not absorbed.
#[test]
fn repeater_forwards_an_identical_reack_once_the_ack_entry_ages_out() {
    let mut mac = make_mac();
    mac.repeater_config_mut().mode = RepeaterMode::On;
    let _repeater_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();

    let mut buf = [0u8; 64];
    let ack = PacketBuilder::new(&mut buf)
        .mac_ack([0xA5; 8])
        .flood_hops(2)
        .build()
        .unwrap();
    let ack: heapless::Vec<u8, 64> = ack.iter().copied().collect();

    mac.radio_mut().queue_received_frame(ack.as_slice());
    assert!(block_on(mac.receive_one(|_, _| {})).unwrap());
    assert!(
        mac.tx_queue_mut().pop_next().is_some(),
        "the first sighting of the ack is forwarded"
    );

    // The same ack inside the window: flood copies of one transmission.
    mac.radio_mut().queue_received_frame(ack.as_slice());
    let _ = block_on(mac.receive_one(|_, _| {})).unwrap();
    assert!(
        mac.tx_queue_mut().pop_next().is_none(),
        "a copy inside the suppression window is not forwarded again"
    );

    // The re-ack that answers a Route Retry carries the option, so it is a
    // different identity and is carried inside the window.
    let mut buf = [0u8; 64];
    let reack = PacketBuilder::new(&mut buf)
        .mac_ack([0xA5; 8])
        .flood_hops(2)
        .option(OptionNumber::RouteRetry, &[])
        .build()
        .unwrap();
    let reack: heapless::Vec<u8, 64> = reack.iter().copied().collect();
    mac.radio_mut().queue_received_frame(reack.as_slice());
    assert!(block_on(mac.receive_one(|_, _| {})).unwrap());
    assert!(
        mac.tx_queue_mut().pop_next().is_some(),
        "a Route Retry re-ack is carried while the first ack is held"
    );

    mac.clock().advance_ms(crate::cache::ACK_DUP_CACHE_TTL_MS);

    mac.radio_mut().queue_received_frame(ack.as_slice());
    assert!(block_on(mac.receive_one(|_, _| {})).unwrap());
    assert!(
        mac.tx_queue_mut().pop_next().is_some(),
        "a re-ack after the ack window is carried onward"
    );
}

/// Queue a flooded beacon at a chosen signal level and report the contention
/// delay the repeater scheduled it with, relative to the clock.
fn flood_contention_delay_at(rssi_dbm: i16, snr: Snr) -> u64 {
    flood_contention_delay_at_sf(None, rssi_dbm, snr)
}

/// [`flood_contention_delay_at`] on a radio reporting spreading factor `sf`.
fn flood_contention_delay_at_sf(sf: Option<u8>, rssi_dbm: i16, snr: Snr) -> u64 {
    let mut mac = make_mac();
    mac.repeater_config_mut().mode = RepeaterMode::On;
    mac.radio_mut().spreading_factor = sf;
    mac.radio_mut().rx_rssi = rssi_dbm;
    mac.radio_mut().rx_snr = snr;
    let _repeater_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();

    let source = DummyIdentity::new([0xAB; 32]);
    let mut buf = [0u8; 256];
    let beacon = PacketBuilder::new(&mut buf)
        .broadcast()
        .source_full(source.public_key())
        .flood_hops(3)
        .build()
        .unwrap();
    let beacon: heapless::Vec<u8, 256> = beacon.iter().copied().collect();

    mac.radio_mut().queue_received_frame(beacon.as_slice());
    assert!(block_on(mac.receive_one(|_, _| {})).unwrap());
    let forwarded = mac.tx_queue_mut().pop_next().unwrap();
    forwarded.not_before_ms.saturating_sub(mac.clock().now_ms())
}

/// `W = W_min + (W_max − W_min) × max(1 − quality, signal)` (channel-access.md
/// § Flood Forwarding Contention). Two receptions demodulated equally cleanly
/// are separated by how loud they were: the faint one covers ground the
/// previous hop did not, so it goes first.
#[test]
fn flood_contention_makes_a_loud_reception_wait_longer_than_a_faint_one() {
    let clean = Snr::from_decibels(10);
    let faint = flood_contention_delay_at(-95, clean);
    let loud = flood_contention_delay_at(-50, clean);

    assert!(
        faint < loud,
        "faint {faint} ms should precede loud {loud} ms at equal quality"
    );
}

/// Either term alone can push the window to its maximum: a reception at the
/// bottom of the SNR band waits as long as one that arrives on top of the
/// sender.
#[test]
fn flood_contention_saturates_at_either_extreme() {
    // T_frame is 100 ms, so W_max is 50 ms and the jitter spans 10 ms. With
    // no spreading factor reported the band is graded as SF10's: its floor
    // is -15 dB, so the band runs from -9 dB to +3 dB.
    let noisy_and_faint = flood_contention_delay_at(-120, Snr::from_decibels(-9));
    let clean_and_loud = flood_contention_delay_at(-20, Snr::from_decibels(20));

    for delay in [noisy_and_faint, clean_and_loud] {
        assert!(
            (50..=60).contains(&delay),
            "{delay} ms should sit at W_max plus jitter"
        );
    }
}

/// A reception below the SNR band barely made it, so it must not tie with
/// one that is merely too close to the sender: it waits out the whole window
/// and the jitter range, forwarding only if no better-placed repeater did.
#[test]
fn flood_contention_holds_a_reception_below_the_band_past_the_window() {
    let below_band = flood_contention_delay_at(-120, Snr::from_decibels(-10));
    assert!(
        (60..=70).contains(&below_band),
        "{below_band} ms should sit past W_max plus jitter"
    );
}

/// The same SNR is a comfortable margin at one spreading factor and a
/// failing link at another, so the band is measured from the floor of the
/// spreading factor in use.
#[test]
fn flood_contention_grades_snr_against_the_spreading_factor_floor() {
    let faint = -110;
    let snr = Snr::from_decibels(-10);
    // SF12's floor is -20 dB: -10 dB sits a third of the way up the band.
    let sf12 = flood_contention_delay_at_sf(Some(12), faint, snr);
    // SF7's floor is -7.5 dB: -10 dB is below it.
    let sf7 = flood_contention_delay_at_sf(Some(7), faint, snr);
    assert!(
        (33..=44).contains(&sf12),
        "{sf12} ms should be two thirds of W_max plus jitter"
    );
    assert!(
        (60..=70).contains(&sf7),
        "{sf7} ms should sit past W_max plus jitter"
    );
    assert_eq!(
        flood_contention_delay_at_sf(Some(10), faint, snr),
        flood_contention_delay_at_sf(None, faint, snr),
        "a radio that reports nothing is graded as SF10"
    );
}

/// With both window bounds collapsed the delay is jitter and nothing else,
/// which is what keeps repeaters that measured a reception identically from
/// transmitting in the same instant.
#[test]
fn flood_contention_leaves_only_jitter_when_the_window_is_collapsed() {
    let mut mac = make_mac();
    {
        let repeater = mac.repeater_config_mut();
        repeater.mode = RepeaterMode::On;
        repeater.flood_contention_min_window_percent = 0;
        repeater.flood_contention_max_window_percent = 0;
    }
    let _repeater_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();

    let source = DummyIdentity::new([0xAB; 32]);
    let mut buf = [0u8; 256];
    let beacon = PacketBuilder::new(&mut buf)
        .broadcast()
        .source_full(source.public_key())
        .flood_hops(3)
        .build()
        .unwrap();
    let beacon: heapless::Vec<u8, 256> = beacon.iter().copied().collect();

    mac.radio_mut().queue_received_frame(beacon.as_slice());
    assert!(block_on(mac.receive_one(|_, _| {})).unwrap());
    let forwarded = mac.tx_queue_mut().pop_next().unwrap();
    let delay = forwarded.not_before_ms.saturating_sub(mac.clock().now_ms());

    assert!(
        (0..=10).contains(&delay),
        "{delay} ms should be jitter only"
    );
}

/// A repeater extends a trace with signal by one record: its repeater hint,
/// then the reading it heard the frame at (packet-options.md § Trace).
#[test]
fn repeater_prepends_its_signal_reading_alongside_the_repeater_hint() {
    let mut mac = make_mac();
    mac.repeater_config_mut().mode = RepeaterMode::On;
    mac.radio_mut().rx_rssi = -93;
    mac.radio_mut().rx_snr = Snr::from_centibels(-45);
    let repeater_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let repeater_hint = mac
        .identity(repeater_id)
        .unwrap()
        .identity()
        .public_key()
        .repeater_hint();

    let source = DummyIdentity::new([0xAB; 32]);
    let mut buf = [0u8; 256];
    let beacon = PacketBuilder::new(&mut buf)
        .broadcast()
        .source_full(source.public_key())
        .flood_hops(3)
        .trace()
        .build()
        .unwrap();
    let beacon: heapless::Vec<u8, 256> = beacon.iter().copied().collect();

    mac.radio_mut().queue_received_frame(beacon.as_slice());
    assert!(block_on(mac.receive_one(|_, _| {})).unwrap());
    let forwarded = mac.tx_queue_mut().pop_next().unwrap();

    let frame = forwarded.frame.as_slice();
    let header = PacketHeader::parse(frame).unwrap();
    let options = ParsedOptions::extract(frame, header.options_range.clone()).unwrap();

    assert_eq!(
        &frame[options.trace.clone().unwrap()],
        // -93 dBm carried as its magnitude, -4.5 dB as -18 quarter-dB steps.
        &[repeater_hint.0[0], repeater_hint.0[1], 93u8, (-18i8) as u8],
        "one hop means one record: the hint, then negative RSSI and signed \
         centibel SNR"
    );
}

/// The same record on the path a ping actually takes. A unicast is forwarded
/// through the same rewrite as a beacon, and this pins that: a repeater that
/// records only its hint reports a path whose per-hop cost is unreadable.
#[test]
fn repeater_prepends_its_signal_reading_when_forwarding_a_unicast() {
    let mut mac = make_mac();
    mac.repeater_config_mut().mode = RepeaterMode::On;
    mac.radio_mut().rx_rssi = -101;
    mac.radio_mut().rx_snr = Snr::from_centibels(35);
    let repeater_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let repeater_hint = mac
        .identity(repeater_id)
        .unwrap()
        .identity()
        .public_key()
        .repeater_hint();

    // Addressed to somebody else, so this node forwards rather than consumes.
    let remote = DummyIdentity::new([0xAB; 32]);
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    let dst = umsh_core::NodeHint([0x77, 0x66, 0x55]);
    let mut buf = [0u8; 256];
    let mut packet = PacketBuilder::new(&mut buf)
        .unicast(dst)
        .source_full(remote.public_key())
        .frame_counter(7)
        .encrypted()
        .flood_hops(3)
        .trace()
        .payload(b"ping")
        .build()
        .unwrap();
    CryptoEngine::new(DummyAes, DummySha)
        .seal_packet(&mut packet, &keys)
        .unwrap();
    mac.radio_mut().queue_received_frame(packet.as_bytes());

    assert!(block_on(mac.receive_one(|_, _| {})).unwrap());
    let forwarded = mac.tx_queue_mut().pop_next().expect("forwarded unicast");

    let frame = forwarded.frame.as_slice();
    let header = PacketHeader::parse(frame).unwrap();
    let options = ParsedOptions::extract(frame, header.options_range.clone()).unwrap();
    let entries: std::vec::Vec<_> = options.trace(frame).unwrap().entries().collect();

    assert_eq!(
        entries,
        [umsh_core::options::TraceEntry {
            hint: repeater_hint,
            signal: Some(HopSignal::from_bytes([101u8, 14u8])),
        }],
        "one hop means one record, hint and reading together"
    );
}

/// A reading past what one byte each can carry has to land on the nearest
/// representable value: a wrapped byte would read as a strong signal.
#[test]
fn hop_signal_saturates_rather_than_wrapping() {
    let mut mac = make_mac();
    mac.repeater_config_mut().mode = RepeaterMode::On;
    mac.radio_mut().rx_rssi = -300;
    mac.radio_mut().rx_snr = Snr::from_centibels(-2000);
    let _repeater_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();

    let source = DummyIdentity::new([0xAB; 32]);
    let mut buf = [0u8; 256];
    let beacon = PacketBuilder::new(&mut buf)
        .broadcast()
        .source_full(source.public_key())
        .flood_hops(3)
        .trace()
        .build()
        .unwrap();
    let beacon: heapless::Vec<u8, 256> = beacon.iter().copied().collect();

    mac.radio_mut().queue_received_frame(beacon.as_slice());
    assert!(block_on(mac.receive_one(|_, _| {})).unwrap());
    let forwarded = mac.tx_queue_mut().pop_next().unwrap();

    let frame = forwarded.frame.as_slice();
    let header = PacketHeader::parse(frame).unwrap();
    let options = ParsedOptions::extract(frame, header.options_range.clone()).unwrap();
    let signal = options
        .trace(frame)
        .and_then(|trace| trace.entries().next())
        .and_then(|entry| entry.signal)
        .unwrap();

    assert_eq!(signal.as_bytes(), [255u8, (-128i8) as u8]);
}

/// A Trace value no form describes is over-limit input from the air, and
/// Trace is forwarding-critical: the forward is declined—quietly—rather
/// than the value trusted as a buffer index, and the frame is still
/// delivered.
#[test]
fn repeater_declines_to_forward_a_malformed_trace_rather_than_panicking() {
    let malformed: [&[u8]; 3] = [
        // A record cut short: 2 mod 4.
        &[0x22; 2],
        &[0x22; 6],
        // Odd, without a form's leading sentinel.
        &[0x01, 0x22, 0x22],
    ];
    for value in malformed {
        let mut mac = make_mac();
        mac.repeater_config_mut().mode = RepeaterMode::On;
        let _repeater_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();

        let source = DummyIdentity::new([0xAB; 32]);
        let mut buf = [0u8; 256];
        let beacon = PacketBuilder::new(&mut buf)
            .broadcast()
            .source_full(source.public_key())
            .flood_hops(3)
            .option(OptionNumber::Trace, value)
            .build()
            .unwrap();
        let beacon: heapless::Vec<u8, 256> = beacon.iter().copied().collect();

        mac.radio_mut().queue_received_frame(beacon.as_slice());
        assert!(
            block_on(mac.receive_one(|_, _| {})).unwrap(),
            "a malformed trace {value:02x?} still delivers the frame"
        );
        assert!(
            mac.tx_queue_mut().pop_next().is_none(),
            "a malformed trace {value:02x?} drops the forward instead"
        );
    }
}

/// A flooded broadcast carrying `trace`, padded with payload so that it
/// leaves `room` bytes below the 255-byte frame limit, as the repeater
/// forwards it. `None` when the repeater does not forward it.
fn forward_traced_beacon(
    mac: &mut TestMac,
    trace: &[u8],
    room: usize,
) -> Option<heapless::Vec<u8, 256>> {
    let max_frame = mac.radio_mut().max_frame_size();
    let source = DummyIdentity::new([0xAB; 32]);
    let build = |buf: &mut [u8], payload: &[u8]| -> heapless::Vec<u8, 256> {
        PacketBuilder::new(buf)
            .broadcast()
            .source_full(source.public_key())
            .flood_hops(3)
            .option(OptionNumber::Trace, trace)
            .payload(payload)
            .build()
            .unwrap()
            .iter()
            .copied()
            .collect()
    };
    let overhead = build(&mut [0u8; 256], &[0]).len() - 1;
    let payload = std::vec![0x5A; max_frame - room - overhead];
    let beacon = build(&mut [0u8; 256], &payload);
    assert_eq!(beacon.len(), max_frame - room);

    mac.radio_mut().queue_received_frame(beacon.as_slice());
    assert!(block_on(mac.receive_one(|_, _| {})).unwrap());
    mac.tx_queue_mut().pop_next().map(|forwarded| {
        assert!(forwarded.frame.len() <= max_frame);
        forwarded.frame.as_slice().iter().copied().collect()
    })
}

/// The Trace option value a forwarded frame carries.
fn forwarded_trace(frame: &[u8]) -> std::vec::Vec<u8> {
    let header = PacketHeader::parse(frame).unwrap();
    let options = ParsedOptions::extract(frame, header.options_range.clone()).unwrap();
    frame[options.trace.unwrap()].to_vec()
}

fn repeater_hint(mac: &TestMac) -> RepeaterHint {
    mac.identity(LocalIdentityId(0))
        .unwrap()
        .identity()
        .public_key()
        .repeater_hint()
}

/// A repeater adds its entry in the trace's own form while there is room,
/// then sheds signal, then the oldest hops, and finally declines the link.
#[test]
fn a_full_trace_degrades_to_fit_the_frame() {
    let records: std::vec::Vec<u8> = [[0x11, 0x12, 0x9C, 0x10], [0x21, 0x22, 0x9C, 0x10]].concat();

    // Room for a record: one is added.
    let mut mac = make_repeater_mac();
    let own = repeater_hint(&mac);
    let frame = forward_traced_beacon(&mut mac, &records, 4).unwrap();
    let trace = forwarded_trace(&frame);
    assert_eq!(trace.len(), 12);
    assert_eq!(trace[..2], own.0);
    assert_eq!(trace[4..], records[..]);

    // Room for a hint but not a record: hints only, every hop kept. The
    // hints-only value (7 bytes) is one byte shorter than the old one, so
    // the record has room to spare.
    let mut mac = make_repeater_mac();
    let frame = forward_traced_beacon(&mut mac, &records, 0).unwrap();
    assert_eq!(
        forwarded_trace(&frame),
        [&[0xFE][..], &own.0, &[0x11, 0x12], &[0x21, 0x22]].concat()
    );

    // A hints-only trace can only take a hint.
    let hints_only = [0xFE, 0x11, 0x12, 0x21, 0x22];
    let mut mac = make_repeater_mac();
    let frame = forward_traced_beacon(&mut mac, &hints_only, 2).unwrap();
    assert_eq!(
        forwarded_trace(&frame),
        [&[0xFE][..], &own.0, &[0x11, 0x12], &[0x21, 0x22]].concat()
    );

    // No room to add anything: truncated, the oldest hop dropped.
    let mut mac = make_repeater_mac();
    let frame = forward_traced_beacon(&mut mac, &hints_only, 0).unwrap();
    assert_eq!(
        forwarded_trace(&frame),
        [&[0xFF][..], &own.0, &[0x11, 0x12]].concat()
    );

    // An empty trace in a full frame: not even a lone 0xFF fits.
    let mut mac = make_repeater_mac();
    assert!(forward_traced_beacon(&mut mac, &[], 0).is_none());
    assert_eq!(mac.counters().forward_dropped_oversize, 1);
}

/// Past 12 bytes the option's length takes a byte of its own, which the
/// repeater counts when it judges what fits.
#[test]
fn a_trace_whose_length_field_would_grow_degrades_instead() {
    let records = [0x31u8; 12];
    // Room for the record's 4 bytes, but not for the length byte as well.
    let mut mac = make_repeater_mac();
    let own = repeater_hint(&mac);
    let frame = forward_traced_beacon(&mut mac, &records, 4).unwrap();
    assert_eq!(
        forwarded_trace(&frame),
        [&[0xFE][..], &own.0, &[0x31; 6]].concat()
    );
    // With that byte too, the record goes in.
    let mut mac = make_repeater_mac();
    let frame = forward_traced_beacon(&mut mac, &records, 5).unwrap();
    assert_eq!(forwarded_trace(&frame).len(), 16);
}

/// What the repeater inserts itself counts against the room too: a traced
/// frame one byte short of the limit, sent on to a link with the same
/// limit, still fits once the repeater adds a Region option.
#[test]
fn a_repeater_inserting_a_region_code_still_fits_the_frame() {
    let records = [0x41u8; 8];
    let mut mac = make_repeater_mac();
    mac.repeater_config_mut().default_region = Some([0x78, 0x53]);
    let own = repeater_hint(&mac);
    let frame = forward_traced_beacon(&mut mac, &records, 1).unwrap();
    let header = PacketHeader::parse(&frame).unwrap();
    let options = ParsedOptions::extract(&frame, header.options_range.clone()).unwrap();
    assert_eq!(options.region, confined([0x78, 0x53]));
    // The Region option's 3 bytes cost the trace its signal and a hop.
    assert_eq!(
        forwarded_trace(&frame),
        [&[0xFF][..], &own.0, &[0x41; 2]].concat()
    );
}

/// A frame that asked for no trace must not grow one: the
/// repeater reports the path it was asked about, and nothing else.
#[test]
fn repeater_does_not_add_a_trace_to_a_frame_that_carries_none() {
    let mut mac = make_mac();
    mac.repeater_config_mut().mode = RepeaterMode::On;
    let _repeater_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();

    let source = DummyIdentity::new([0xAB; 32]);
    let mut buf = [0u8; 256];
    let beacon = PacketBuilder::new(&mut buf)
        .broadcast()
        .source_full(source.public_key())
        .flood_hops(3)
        .build()
        .unwrap();
    let beacon: heapless::Vec<u8, 256> = beacon.iter().copied().collect();

    mac.radio_mut().queue_received_frame(beacon.as_slice());
    assert!(block_on(mac.receive_one(|_, _| {})).unwrap());
    let forwarded = mac.tx_queue_mut().pop_next().unwrap();

    let frame = forwarded.frame.as_slice();
    let header = PacketHeader::parse(frame).unwrap();
    let options = ParsedOptions::extract(frame, header.options_range.clone()).unwrap();
    assert!(options.trace.is_none());
}

/// Hearing our own broadcast—off a repeater, off a reflection, off our own
/// receiver during a post-TX listen—must not put it back on the air. The
/// forwarding rewrite would prepend our repeater hint to the trace route,
/// teaching the destination a return path that begins by routing back through
/// the sender.
#[test]
fn repeater_does_not_forward_a_broadcast_it_originated() {
    let local = DummyIdentity::new([0x10; 32]);
    let local_key = *local.public_key();
    let mut mac = make_mac();
    mac.repeater_config_mut().mode = RepeaterMode::On;
    mac.add_identity(local).unwrap();

    let mut buf = [0u8; 256];
    let beacon = PacketBuilder::new(&mut buf)
        .broadcast()
        .source_full(&local_key)
        .flood_hops(3)
        .build()
        .unwrap();
    let beacon: heapless::Vec<u8, 256> = beacon.iter().copied().collect();

    mac.radio_mut().queue_received_frame(beacon.as_slice());
    let _ = block_on(mac.receive_one(|_, _| {})).unwrap();
    assert!(
        mac.tx_queue_mut().pop_next().is_none(),
        "a repeater must not relay its own transmission"
    );
}

/// Whether `mac` has a forward queued.
fn has_queued_forward(mac: &TestMac) -> bool {
    mac.tx_queue()
        .iter()
        .any(|entry| entry.priority == TxPriority::Forward)
}

/// A frame this node sent by hint is known again by what it sent, not by
/// the hint: a neighbor's repeat of it is not repeated here.
#[test]
fn repeater_does_not_forward_its_own_broadcast_sent_by_hint() {
    let mut mac = make_mac();
    mac.repeater_config_mut().mode = RepeaterMode::On;
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    mac.queue_broadcast(
        local_id,
        b"hello",
        &SendOptions::default().with_flood_hops(3),
    )
    .unwrap();
    block_on(mac.transmit_next(&mut |_, _| {})).unwrap();
    let sent = mac.radio().transmitted[0].clone();
    let header = PacketHeader::parse(sent.as_slice()).unwrap();
    assert!(matches!(header.source, umsh_core::SourceAddrRef::Hint(_)));

    mac.radio_mut().queue_received_frame(sent.as_slice());
    let _ = block_on(mac.receive_one(|_, _| {})).unwrap();
    assert!(
        !has_queued_forward(&mac),
        "a repeater must not relay its own transmission"
    );
}

/// A hint is a three-byte prefix of a key, and another node's key can share
/// ours. A frame sent by hint that this node never sent is that node's, and
/// is carried like anyone else's.
#[test]
fn repeater_forwards_a_broadcast_from_a_node_sharing_its_hint() {
    let local = DummyIdentity::new([0x10; 32]);
    let local_hint = local.public_key().hint();
    let mut mac = make_mac();
    mac.repeater_config_mut().mode = RepeaterMode::On;
    mac.add_identity(local).unwrap();

    let mut buf = [0u8; 256];
    let beacon = PacketBuilder::new(&mut buf)
        .broadcast()
        .source_hint(local_hint)
        .flood_hops(3)
        .build()
        .unwrap();
    let beacon: heapless::Vec<u8, 256> = beacon.iter().copied().collect();

    mac.radio_mut().queue_received_frame(beacon.as_slice());
    let _ = block_on(mac.receive_one(|_, _| {})).unwrap();
    assert!(has_queued_forward(&mac));
}

/// A destination hint matching one of ours decides nothing on its own: a
/// packet no key of ours opens is for another node sharing the hint, and is
/// carried.
#[test]
fn repeater_forwards_a_unicast_for_a_node_sharing_its_hint() {
    let local = DummyIdentity::new([0x10; 32]);
    let local_hint = local.public_key().hint();
    let mut mac = make_mac();
    mac.repeater_config_mut().mode = RepeaterMode::On;
    mac.add_identity(local).unwrap();

    let remote = DummyIdentity::new([0xAB; 32]);
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    // No pairwise keys installed, so the MAC cannot open it.
    let frame = build_received_unicast_frame(
        &remote,
        &keys,
        &local_hint,
        b"hello",
        false,
        Some((3, 0)),
        None,
        None,
    );

    mac.radio_mut().queue_received_frame(frame.as_slice());
    let _ = block_on(mac.receive_one(|_, _| {})).unwrap();
    assert!(has_queued_forward(&mac));
}

/// A packet one of our keys opens has arrived, and a later copy of it—a
/// replay the window turns away—has nowhere further to go either.
#[test]
fn repeater_does_not_forward_a_unicast_it_opened_or_its_replay() {
    let mut mac = make_mac();
    mac.repeater_config_mut().mode = RepeaterMode::On;
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_id = mac.add_peer(*remote.public_key()).unwrap();
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    mac.install_pairwise_keys(local_id, peer_id, keys.clone())
        .unwrap();
    let dst_hint = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();

    for _ in 0..2 {
        mac.radio_mut().queue_received_unicast_with_route(
            &remote,
            &keys,
            &dst_hint,
            b"hello",
            false,
            7,
            Some((3, 0)),
            None,
            None,
        );
        let _ = block_on(mac.receive_one(|_, _| {})).unwrap();
        assert!(!has_queued_forward(&mac));
    }
}

#[test]
fn receive_one_repeater_inserts_region_on_untagged_flood_forward() {
    let mut mac = make_mac();
    mac.repeater_config_mut().mode = RepeaterMode::On;
    mac.repeater_config_mut()
        .regions
        .push([0x78, 0x53])
        .unwrap();
    mac.repeater_config_mut().default_region = Some([0x78, 0x53]);
    let _repeater_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();

    let remote = DummyIdentity::new([0xAB; 32]);
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    let frame = build_received_unicast_frame(
        &remote,
        &keys,
        &umsh_core::NodeHint([0x77, 0x66, 0x55]),
        b"hello",
        false,
        Some((4, 1)),
        None,
        None,
    );

    mac.radio_mut().queue_received_frame(frame.as_slice());
    assert!(block_on(mac.receive_one(|_, _| {})).unwrap());

    let forwarded = mac.tx_queue_mut().pop_next().unwrap();
    let header = PacketHeader::parse(forwarded.frame.as_slice()).unwrap();
    let options =
        ParsedOptions::extract(forwarded.frame.as_slice(), header.options_range.clone()).unwrap();

    assert_eq!(options.region, confined([0x78, 0x53]));
    assert_eq!(header.flood_hops.unwrap(), FloodHops::new(3, 2).unwrap());
}

/// Flood-forward an untagged unicast through a repeater configured with
/// `regions` but the supplied `default_region`, and report the region code
/// carried by the forwarded frame.
fn forwarded_region_for_untagged_flood(
    regions: &[[u8; 2]],
    default_region: Option<[u8; 2]>,
) -> Option<RegionOption> {
    let mut mac = make_mac();
    mac.repeater_config_mut().mode = RepeaterMode::On;
    for region in regions {
        mac.repeater_config_mut().regions.push(*region).unwrap();
    }
    mac.repeater_config_mut().default_region = default_region;
    let _repeater_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();

    let remote = DummyIdentity::new([0xAB; 32]);
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    let frame = build_received_unicast_frame(
        &remote,
        &keys,
        &umsh_core::NodeHint([0x77, 0x66, 0x55]),
        b"hello",
        false,
        Some((4, 1)),
        None,
        None,
    );

    mac.radio_mut().queue_received_frame(frame.as_slice());
    assert!(block_on(mac.receive_one(|_, _| {})).unwrap());

    let forwarded = mac.tx_queue_mut().pop_next().unwrap();
    let header = PacketHeader::parse(forwarded.frame.as_slice()).unwrap();
    ParsedOptions::extract(forwarded.frame.as_slice(), header.options_range.clone())
        .unwrap()
        .region
}

#[test]
fn receive_one_repeater_leaves_untagged_flood_untagged_without_a_default_region() {
    assert_eq!(
        forwarded_region_for_untagged_flood(&[[0x78, 0x53]], None),
        None,
        "a configured region list must not imply a default region to insert"
    );
}

#[test]
fn receive_one_repeater_inserts_the_default_region_not_the_first_configured_one() {
    assert_eq!(
        forwarded_region_for_untagged_flood(&[[0x31, 0xD9], [0x78, 0x53]], Some([0x78, 0x53])),
        confined([0x78, 0x53])
    );
    // The default region need not appear in the filter list at all.
    assert_eq!(
        forwarded_region_for_untagged_flood(&[[0x31, 0xD9]], Some([0xAB, 0xCD])),
        confined([0xAB, 0xCD])
    );
}

#[test]
fn receive_one_repeater_without_configured_regions_forwards_tagged_floods() {
    let mut mac = make_mac();
    mac.repeater_config_mut().mode = RepeaterMode::On;
    let _repeater_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();

    let remote = DummyIdentity::new([0xAB; 32]);
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    let mut buf = [0u8; 256];
    let mut packet = PacketBuilder::new(&mut buf)
        .unicast(umsh_core::NodeHint([0x77, 0x66, 0x55]))
        .source_full(remote.public_key())
        .frame_counter(7)
        .encrypted()
        .flood_hops(4)
        .regions(&umsh_core::RegionList::one([0x78, 0x53]))
        .payload(b"hello")
        .build()
        .unwrap();
    {
        packet.header().unwrap();
        packet.as_bytes_mut()[1] = FloodHops::new(4, 0).unwrap().0;
    }
    CryptoEngine::new(DummyAes, DummySha)
        .seal_packet(&mut packet, &keys)
        .unwrap();

    mac.radio_mut().queue_received_frame(packet.as_bytes());
    assert!(block_on(mac.receive_one(|_, _| {})).unwrap());

    let forwarded = mac.tx_queue_mut().pop_next().expect(
        "an empty region list imposes no regional restriction, so a tagged \
         flood packet must still be forwarded",
    );
    let header = PacketHeader::parse(forwarded.frame.as_slice()).unwrap();
    let options =
        ParsedOptions::extract(forwarded.frame.as_slice(), header.options_range.clone()).unwrap();
    assert_eq!(options.region, confined([0x78, 0x53]));
}

#[test]
fn receive_one_repeater_counts_configured_region_refusal_as_policy_drop() {
    let mut mac = make_mac();
    mac.repeater_config_mut().mode = RepeaterMode::On;
    mac.repeater_config_mut()
        .regions
        .push([0x31, 0xD9])
        .unwrap();
    let _repeater_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();

    let remote = DummyIdentity::new([0xAB; 32]);
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    let mut buf = [0u8; 256];
    let mut packet = PacketBuilder::new(&mut buf)
        .unicast(umsh_core::NodeHint([0x77, 0x66, 0x55]))
        .source_full(remote.public_key())
        .frame_counter(7)
        .encrypted()
        .flood_hops(4)
        .regions(&umsh_core::RegionList::one([0x78, 0x53]))
        .payload(b"hello")
        .build()
        .unwrap();
    {
        packet.header().unwrap();
        packet.as_bytes_mut()[1] = FloodHops::new(4, 0).unwrap().0;
    }
    CryptoEngine::new(DummyAes, DummySha)
        .seal_packet(&mut packet, &keys)
        .unwrap();

    mac.radio_mut().queue_received_frame(packet.as_bytes());
    assert!(!block_on(mac.receive_one(|_, _| {})).unwrap());
    assert!(mac.tx_queue_mut().pop_next().is_none());
    assert_eq!(mac.counters().forward_dropped_policy, 1);
}

/// Whether a repeater with a default region flood-forwards a unicast
/// carrying the given option.
#[test]
fn repeater_does_not_flood_a_packet_that_has_already_flooded_fifteen_hops() {
    let forwarded_at = |remaining: u8, accumulated: u8| {
        let mut mac = make_mac();
        mac.repeater_config_mut().mode = RepeaterMode::On;
        let _repeater_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
        let remote = DummyIdentity::new([0xAB; 32]);
        let group_key = GroupKey([0x5A; 32]);
        let group_hint = mac.crypto().derive_group_hint(&group_key);
        let keys = PairwiseKeys {
            k_enc: [1; 32],
            k_mic: [2; 32],
        };
        mac.add_group(group_key).unwrap();
        mac.radio_mut().queue_received_multicast_with_flood(
            &remote,
            group_hint,
            &keys,
            b"group",
            Some((remaining, accumulated)),
        );
        let _ = block_on(mac.receive_one(|_, _| {})).unwrap();
        !mac.tx_queue().is_empty()
    };

    assert!(forwarded_at(1, 14));
    assert!(!forwarded_at(1, 15));
}

fn repeater_forwards_flood_with_option(number: OptionNumber, value: &[u8]) -> bool {
    repeater_forward_of_flood_with_options(&[(number, value)]).is_some()
}

/// The frame a repeater queues for a flood carrying `options`, if any.
fn repeater_forward_of_flood_with_options(
    options: &[(OptionNumber, &[u8])],
) -> Option<heapless::Vec<u8, 256>> {
    let mut mac = make_mac();
    mac.repeater_config_mut().mode = RepeaterMode::On;
    mac.repeater_config_mut().default_region = Some([0x78, 0x53]);
    let _repeater_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();

    let remote = DummyIdentity::new([0xAB; 32]);
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    let mut buf = [0u8; 256];
    let mut builder = PacketBuilder::new(&mut buf)
        .unicast(umsh_core::NodeHint([0x77, 0x66, 0x55]))
        .source_full(remote.public_key())
        .frame_counter(7)
        .encrypted()
        .flood_hops(4);
    for (number, value) in options {
        builder = builder.option(*number, value);
    }
    let mut packet = builder.payload(b"hello").build().unwrap();
    {
        packet.header().unwrap();
        packet.as_bytes_mut()[1] = FloodHops::new(4, 0).unwrap().0;
    }
    CryptoEngine::new(DummyAes, DummySha)
        .seal_packet(&mut packet, &keys)
        .unwrap();

    mac.radio_mut().queue_received_frame(packet.as_bytes());
    let _ = block_on(mac.receive_one(|_, _| {})).unwrap();
    let queued = mac.tx_queue_mut().pop_next()?;
    let mut frame = heapless::Vec::new();
    frame.extend_from_slice(queued.frame.as_slice()).unwrap();
    Some(frame)
}

#[test]
fn receive_one_repeater_refuses_repeated_critical_singletons_and_keeps_the_first_of_others() {
    assert!(
        repeater_forward_of_flood_with_options(&[
            (OptionNumber::MinRssi, &[0xFF]),
            (OptionNumber::MinRssi, &[0xFF]),
        ])
        .is_none()
    );

    let forwarded = repeater_forward_of_flood_with_options(&[
        (OptionNumber::Trace, &[0xA1, 0xA2, 90, 40]),
        (OptionNumber::Trace, &[0xB1, 0xB2, 90, 40]),
    ])
    .expect("a repeated trace is forwarded");
    let header = PacketHeader::parse(forwarded.as_slice()).unwrap();
    let traces: heapless::Vec<heapless::Vec<u8, 16>, 4> =
        umsh_core::iter_options(forwarded.as_slice(), header.options_range.clone())
            .filter_map(Result::ok)
            .filter(|(number, _)| OptionNumber::from(*number) == OptionNumber::Trace)
            .map(|(_, value)| heapless::Vec::from_slice(value).unwrap())
            .collect();
    assert_eq!(traces.len(), 1, "only the first occurrence is carried on");
    assert_eq!(&traces[0][4..], &[0xA1, 0xA2, 90, 40]);
}

/// Forwarding and delivery criticality are independent: a repeater carries
/// an unknown delivery-critical option on, and refuses an unknown
/// forwarding-critical one.
#[test]
fn receive_one_repeater_judges_unknown_options_by_forwarding_class() {
    assert!(repeater_forwards_flood_with_option(
        OptionNumber::Unknown(12),
        &[]
    ));
    assert!(!repeater_forwards_flood_with_option(
        OptionNumber::Unknown(1),
        &[]
    ));
    assert!(!repeater_forwards_flood_with_option(
        OptionNumber::Unknown(13),
        &[]
    ));
}

/// What a destination does with an ack-requesting unicast carrying
/// `option`: whether it delivered it and whether it queued an ack.
fn destination_handling_of_unicast_with_option(option: OptionNumber) -> (bool, bool, u32) {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_key = *remote.public_key();
    mac.add_peer(peer_key).unwrap();
    let keys = mac.crypto().derive_pairwise_keys(
        &SharedSecret([0u8; 32]),
        mac.identity(local_id).unwrap().identity().public_key(),
        &peer_key,
    );
    let dst_hint = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();
    let mut buf = [0u8; 256];
    let mut packet = PacketBuilder::new(&mut buf)
        .unicast(dst_hint)
        .source_full(&peer_key)
        .frame_counter(7)
        .ack_requested()
        .encrypted()
        .option(option, &[])
        .payload(b"hello")
        .build()
        .unwrap();
    mac.crypto().seal_packet(&mut packet, &keys).unwrap();
    mac.radio_mut().queue_received_frame(packet.as_bytes());

    let mut delivered = false;
    let _ = block_on(mac.receive_one(|_, event| {
        delivered |= received_of_type(&event, PacketType::UnicastAckReq).is_some();
    }));
    let acked = core::iter::from_fn(|| mac.tx_queue_mut().pop_next()).any(|queued| {
        PacketHeader::parse(queued.frame.as_slice())
            .is_ok_and(|header| header.packet_type() == PacketType::MacAck)
    });
    (delivered, acked, mac.counters().rx_delivery_refused)
}

/// An endpoint that does not recognize a delivery-critical option neither
/// delivers nor acknowledges the frame, and counts the refusal. Unknown
/// options of the other classes do not stop delivery.
#[test]
fn receive_one_destination_refuses_unknown_delivery_critical_options() {
    assert_eq!(
        destination_handling_of_unicast_with_option(OptionNumber::Unknown(12)),
        (false, false, 1)
    );
    assert_eq!(
        destination_handling_of_unicast_with_option(OptionNumber::Unknown(13)),
        (false, false, 1)
    );
    for option in [OptionNumber::Unknown(1), OptionNumber::Unknown(14)] {
        assert_eq!(
            destination_handling_of_unicast_with_option(option),
            (true, true, 0),
            "{option:?}"
        );
    }
}

#[test]
fn receive_one_repeater_does_not_forward_malformed_critical_options() {
    // Well-formed controls: the same frames forward.
    // A region list of one or several codes, and an intent.
    for value in [&[0x78, 0x53][..], &[0x78, 0x53, 0x52, 0x42], &[0x0A]] {
        assert!(repeater_forwards_flood_with_option(
            OptionNumber::Region,
            value
        ));
    }
    assert!(repeater_forwards_flood_with_option(
        OptionNumber::MinRssi,
        &[0xFF]
    ));
    assert!(repeater_forwards_flood_with_option(
        OptionNumber::MinSnr,
        &[0x80]
    ));

    for (number, value) in [
        (OptionNumber::Region, &[][..]),
        (OptionNumber::Region, &[0x78, 0x53, 0x00][..]),
        (OptionNumber::MinRssi, &[0x00, 0x82][..]),
        (OptionNumber::MinSnr, &[0x00, 0xFD][..]),
    ] {
        assert!(
            !repeater_forwards_flood_with_option(number, value),
            "{number:?} with {} bytes must not be forwarded",
            value.len()
        );
    }
}

#[test]
fn receive_one_repeater_preserves_existing_region_without_inserting_another() {
    let mut mac = make_mac();
    mac.repeater_config_mut().mode = RepeaterMode::On;
    mac.repeater_config_mut()
        .regions
        .push([0x31, 0xD9])
        .unwrap();
    mac.repeater_config_mut()
        .regions
        .push([0x78, 0x53])
        .unwrap();
    let _repeater_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();

    let remote = DummyIdentity::new([0xAB; 32]);
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    let mut buf = [0u8; 256];
    let mut packet = PacketBuilder::new(&mut buf)
        .unicast(umsh_core::NodeHint([0x77, 0x66, 0x55]))
        .source_full(remote.public_key())
        .frame_counter(7)
        .encrypted()
        .flood_hops(4)
        .regions(&umsh_core::RegionList::one([0x78, 0x53]))
        .payload(b"hello")
        .build()
        .unwrap();
    {
        packet.header().unwrap();
        packet.as_bytes_mut()[1] = FloodHops::new(4, 0).unwrap().0;
    }
    CryptoEngine::new(DummyAes, DummySha)
        .seal_packet(&mut packet, &keys)
        .unwrap();

    mac.radio_mut().queue_received_frame(packet.as_bytes());
    assert!(block_on(mac.receive_one(|_, _| {})).unwrap());

    let forwarded = mac.tx_queue_mut().pop_next().unwrap();
    let header = PacketHeader::parse(forwarded.frame.as_slice()).unwrap();
    let options =
        ParsedOptions::extract(forwarded.frame.as_slice(), header.options_range.clone()).unwrap();
    let region_occurrences = iter_options(forwarded.frame.as_slice(), header.options_range.clone())
        .filter_map(Result::ok)
        .filter(|(number, _)| OptionNumber::from(*number) == OptionNumber::Region)
        .count();

    assert_eq!(options.region, confined([0x78, 0x53]));
    assert_eq!(region_occurrences, 1);
}

fn confined(code: [u8; 2]) -> Option<RegionOption> {
    Some(RegionOption::List(RegionList::one(code)))
}

/// Flood-forward a unicast carrying one Region option per entry of
/// `values`, through a repeater with `regions` and `default_region`.
/// Returns the forwarded frame's Region option values, or `None` if the
/// repeater did not forward it.
fn forwarded_region_values(
    regions: &[[u8; 2]],
    default_region: Option<[u8; 2]>,
    values: &[&[u8]],
) -> Option<std::vec::Vec<std::vec::Vec<u8>>> {
    let mut mac = make_mac();
    mac.repeater_config_mut().mode = RepeaterMode::On;
    for region in regions {
        mac.repeater_config_mut().regions.push(*region).unwrap();
    }
    mac.repeater_config_mut().default_region = default_region;
    let _repeater_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();

    let remote = DummyIdentity::new([0xAB; 32]);
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    let mut buf = [0u8; 256];
    let mut builder = PacketBuilder::new(&mut buf)
        .unicast(umsh_core::NodeHint([0x77, 0x66, 0x55]))
        .source_full(remote.public_key())
        .frame_counter(7)
        .encrypted()
        .flood_hops(4);
    for value in values {
        builder = builder.option(OptionNumber::Region, value);
    }
    let mut packet = builder.payload(b"hello").build().unwrap();
    CryptoEngine::new(DummyAes, DummySha)
        .seal_packet(&mut packet, &keys)
        .unwrap();

    mac.radio_mut().queue_received_frame(packet.as_bytes());
    let _ = block_on(mac.receive_one(|_, _| {})).unwrap();
    let forwarded = mac.tx_queue_mut().pop_next()?;
    let header = PacketHeader::parse(forwarded.frame.as_slice()).unwrap();
    Some(
        iter_options(forwarded.frame.as_slice(), header.options_range.clone())
            .filter_map(Result::ok)
            .filter(|(number, _)| OptionNumber::from(*number) == OptionNumber::Region)
            .map(|(_, value)| value.to_vec())
            .collect(),
    )
}

/// A repeater reads the first Region option and carries only that one on.
#[test]
fn receive_one_repeater_reads_and_carries_only_the_first_region_option() {
    const SJC: [u8; 2] = [0x78, 0x53];
    const OTHER: [u8; 2] = [0x31, 0xD9];
    assert_eq!(
        forwarded_region_values(&[SJC], None, &[&SJC, &OTHER]),
        Some(vec![SJC.to_vec()])
    );
    // A later option that would match does not admit the packet.
    assert_eq!(forwarded_region_values(&[SJC], None, &[&OTHER, &SJC]), None);
}

/// A list confines the packet to any of its regions, and is carried
/// unchanged (UEP-0023 § A Region List).
#[test]
fn receive_one_repeater_forwards_a_region_list_matching_any_listed_region() {
    const SJC: [u8; 2] = [0x78, 0x53];
    const MFR: [u8; 2] = [0x52, 0x42];
    const SFO: [u8; 2] = [0x77, 0xBF];
    let list = [0x78, 0x53, 0x52, 0x42];
    for regions in [&[MFR][..], &[SJC], &[]] {
        assert_eq!(
            forwarded_region_values(regions, Some(SFO), &[&list]),
            Some(vec![list.to_vec()]),
            "{regions:?}"
        );
    }
    assert_eq!(forwarded_region_values(&[SFO], None, &[&list]), None);
    // A longer list than a sender may send is matched on its first four
    // regions, and carried whole.
    let long = [1, 1, 2, 2, 3, 3, 4, 4, 0x52, 0x42];
    assert_eq!(forwarded_region_values(&[MFR], None, &[&long]), None);
    assert_eq!(
        forwarded_region_values(&[[4, 4]], None, &[&long]),
        Some(vec![long.to_vec()])
    );
}

/// An intent leaves the packet unconfined: it is forwarded whatever the
/// repeater's regions, and a default region replaces it (UEP-0023 §
/// Replacing an Intent).
#[test]
fn receive_one_repeater_replaces_an_intent_with_its_default_region() {
    const MFR: [u8; 2] = [0x52, 0x42];
    const SFO: [u8; 2] = [0x77, 0xBF];
    assert_eq!(
        forwarded_region_values(&[SFO], Some(MFR), &[&[0x0A]]),
        Some(vec![MFR.to_vec()])
    );
    // Without a default region the intent is carried unchanged.
    assert_eq!(
        forwarded_region_values(&[SFO], None, &[&[0x0A]]),
        Some(vec![vec![0x0A]])
    );
}

/// The UEP-0023 Appendix B frames: an intent replaced, byte for byte.
#[test]
fn receive_one_repeater_replacing_an_intent_matches_the_spec_vector() {
    let sent = [
        0xD1, 0x40, 0x6C, 0x28, 0xFD, 0xED, 0x54, 0xA5, 0xE0, 0x00, 0x00, 0x00, 0x0A, 0xB1, 0x0A,
        0xFF, 0xB7, 0xC4, 0x59, 0xEC, 0x72, 0xBD, 0xEA, 0xE9, 0x59, 0xDB, 0x86, 0xBA, 0xAD, 0x14,
        0x9C, 0x92, 0x5F, 0xB4, 0x0B,
    ];
    let replaced = [
        0xD1, 0x31, 0x6C, 0x28, 0xFD, 0xED, 0x54, 0xA5, 0xE0, 0x00, 0x00, 0x00, 0x0A, 0xB2, 0x52,
        0x42, 0xFF, 0xB7, 0xC4, 0x59, 0xEC, 0x72, 0xBD, 0xEA, 0xE9, 0x59, 0xDB, 0x86, 0xBA, 0xAD,
        0x14, 0x9C, 0x92, 0x5F, 0xB4, 0x0B,
    ];
    let mut mac = make_mac();
    mac.repeater_config_mut().mode = RepeaterMode::On;
    mac.repeater_config_mut().default_region = Some([0x52, 0x42]);
    let _repeater_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    mac.radio_mut().queue_received_frame(&sent);
    let _ = block_on(mac.receive_one(|_, _| {})).unwrap();
    let forwarded = mac.tx_queue_mut().pop_next().unwrap();
    assert_eq!(forwarded.frame.as_slice(), replaced);
}

#[test]
fn receive_one_defers_pending_forward_when_duplicate_is_overheard() {
    let mut mac = make_mac();
    mac.repeater_config_mut().mode = RepeaterMode::On;
    let _repeater_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();

    let remote = DummyIdentity::new([0xAB; 32]);
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    let frame = build_received_unicast_frame(
        &remote,
        &keys,
        &umsh_core::NodeHint([0x77, 0x66, 0x55]),
        b"hello",
        false,
        Some((4, 0)),
        None,
        None,
    );

    mac.radio_mut().queue_received_frame(frame.as_slice());
    assert!(block_on(mac.receive_one(|_, _| {})).unwrap());
    assert_eq!(mac.tx_queue().len(), 1);

    // The originator sending again is a copy from behind: nobody has carried
    // the packet on, so the forward keeps its place.
    mac.radio_mut().queue_received_frame(frame.as_slice());
    assert!(!block_on(mac.receive_one(|_, _| {})).unwrap());
    let forwarded = mac.tx_queue_mut().pop_next().unwrap();
    assert_eq!(forwarded.forward_deferrals, 0);
    mac.tx_queue_mut().enqueue_entry(forwarded).unwrap();

    // Another repeater's forward of the same reception has carried it as far
    // as this one would.
    let carried = pending_forward_frame(&mut mac);
    mac.radio_mut().queue_received_frame(carried.as_slice());
    let handled = block_on(mac.receive_one(|_, _| {})).unwrap();

    assert!(!handled);
    assert_eq!(mac.tx_queue().len(), 1);
    let forwarded = mac.tx_queue_mut().pop_next().unwrap();
    assert_eq!(forwarded.priority, TxPriority::Forward);
    assert_eq!(forwarded.forward_deferrals, 1);
}

#[test]
fn a_routed_hop_does_not_give_way_to_another_copy() {
    let mut mac = make_mac();
    mac.repeater_config_mut().mode = RepeaterMode::On;
    let repeater_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let repeater_hint = mac
        .identity(repeater_id)
        .unwrap()
        .identity()
        .public_key()
        .repeater_hint();

    let remote = DummyIdentity::new([0xAB; 32]);
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    let frame = build_received_unicast_frame(
        &remote,
        &keys,
        &umsh_core::NodeHint([0x77, 0x66, 0x55]),
        b"hello",
        false,
        Some((4, 0)),
        None,
        Some(&[repeater_hint]),
    );

    mac.radio_mut().queue_received_frame(frame.as_slice());
    assert!(block_on(mac.receive_one(|_, _| {})).unwrap());
    let carried = pending_forward_frame(&mut mac);

    // Neither the previous hop's retry nor a hint-sharing repeater's forward
    // moves a hop the route named this node for.
    for copy in [frame.as_slice(), carried.as_slice()] {
        mac.radio_mut().queue_received_frame(copy);
        let _ = block_on(mac.receive_one(|_, _| {})).unwrap();
    }
    let forwarded = mac.tx_queue_mut().pop_next().unwrap();
    assert_eq!(forwarded.forward_deferrals, 0);
}

/// The frame of the one forward waiting in `mac`'s queue: what another
/// forwarder at the same hop would put on the air. The entry goes back as
/// it was.
fn pending_forward_frame(mac: &mut TestMac) -> heapless::Vec<u8, 256> {
    let queued = mac.tx_queue_mut().pop_next().unwrap();
    assert_eq!(queued.priority, TxPriority::Forward);
    let frame = queued.frame.clone();
    mac.tx_queue_mut().enqueue_entry(queued).unwrap();
    frame
}

#[test]
fn receive_one_drops_pending_forward_on_the_third_overheard_copy() {
    let mut mac = make_mac();
    mac.repeater_config_mut().mode = RepeaterMode::On;
    let _repeater_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();

    let remote = DummyIdentity::new([0xAB; 32]);
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    let frame = build_received_unicast_frame(
        &remote,
        &keys,
        &umsh_core::NodeHint([0x77, 0x66, 0x55]),
        b"hello",
        false,
        Some((4, 0)),
        None,
        None,
    );

    mac.radio_mut().queue_received_frame(frame.as_slice());
    assert!(block_on(mac.receive_one(|_, _| {})).unwrap());
    assert_eq!(mac.tx_queue().len(), 1);

    assert_eq!(mac.repeater_config().flood_contention_abandon_copies, 3);
    let carried = pending_forward_frame(&mut mac);

    // The first two copies overheard from other repeaters defer the forward.
    for copy in 1..=2 {
        mac.radio_mut().queue_received_frame(carried.as_slice());
        let handled = block_on(mac.receive_one(|_, _| {})).unwrap();
        assert!(!handled);
        assert_eq!(mac.tx_queue().len(), 1, "copy {copy} defers");
    }

    // The third drops it.
    mac.radio_mut().queue_received_frame(carried.as_slice());
    let handled = block_on(mac.receive_one(|_, _| {})).unwrap();
    assert!(!handled);
    assert!(
        mac.tx_queue().is_empty(),
        "the third copy abandons the forward"
    );
}

#[test]
fn poll_cycle_holds_application_tx_while_forward_listen_is_active() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let peer_key = test_pubkey(0xAB);
    let peer_id = mac.add_peer(peer_key).unwrap();
    mac.install_pairwise_keys(
        local_id,
        peer_id,
        PairwiseKeys {
            k_enc: [1; 32],
            k_mic: [2; 32],
        },
    )
    .unwrap();

    let route = [RepeaterHint([1, 2])];
    let options = SendOptions::default()
        .with_ack_requested(true)
        .try_with_source_route(&route)
        .unwrap();
    let receipt = mac
        .queue_unicast(local_id, &peer_key, b"hello", &options)
        .unwrap()
        .unwrap();
    mac.tx_queue_mut()
        .enqueue(TxPriority::Application, b"later", None, None)
        .unwrap();

    block_on(mac.poll_cycle(|_, _| {})).unwrap();

    assert_eq!(mac.radio().transmitted.len(), 1);
    assert_eq!(mac.tx_queue().len(), 1);
    assert_eq!(
        mac.tx_queue_mut().pop_next().unwrap().frame.as_slice(),
        b"later"
    );
    assert!(matches!(
        mac.identity(local_id)
            .unwrap()
            .pending_ack(&receipt)
            .unwrap()
            .state,
        AckState::AwaitingConfirmation { .. }
    ));
}

#[test]
fn counters_tally_every_transmission_including_forwards() {
    let mut mac = make_mac();
    assert_eq!(mac.counters(), crate::MacCounters::default());

    // No identity on these, which is what a forwarded frame looks like:
    // they emit no event, so only the counter can see them.
    mac.tx_queue_mut()
        .enqueue(TxPriority::Application, b"app", None, None)
        .unwrap();
    mac.tx_queue_mut()
        .enqueue(TxPriority::Retry, b"retry", Some(SendReceipt(7)), None)
        .unwrap();
    block_on(mac.drain_tx_queue(&mut |_, _| {})).unwrap();

    assert_eq!(mac.counters().tx_frames, 2);
    assert_eq!(mac.counters().tx_abandoned, 0);
}

#[test]
fn counters_record_a_frame_abandoned_to_a_busy_channel() {
    let mut mac = make_mac();
    for _ in 0..crate::MAX_CAD_ATTEMPTS {
        mac.radio_mut().cad_responses.push_back(true).unwrap();
    }
    mac.tx_queue_mut()
        .enqueue(TxPriority::Application, b"app", None, None)
        .unwrap();

    // Each busy CAD requeues with a backoff, so the queue has to be
    // drained repeatedly to walk the frame through its attempts, and what
    // held the channel is listened for before each.
    for _ in 0..crate::MAX_CAD_ATTEMPTS {
        assert!(!block_on(mac.receive_one(|_, _| {})).unwrap());
        block_on(mac.drain_tx_queue(&mut |_, _| {})).unwrap();
        mac.clock().advance_ms(60_000);
    }

    assert!(mac.radio().transmitted.is_empty());
    assert_eq!(mac.counters().tx_frames, 0);
    assert_eq!(mac.counters().tx_abandoned, 1);
    assert!(mac.tx_queue().is_empty());
}

/// A node hearing traffic it cannot use still counts the reception. The
/// gap between the two numbers is the whole point: it is what tells a
/// deaf radio (`rx_frames` flat) apart from a busy neighborhood
/// (`rx_frames` climbing, `rx_accepted` not).
#[test]
fn counters_separate_receptions_from_receptions_that_meant_something() {
    let mut mac = make_mac();
    mac.radio_mut().queue_received_frame(b"not a umsh frame");
    let handled = block_on(mac.receive_one(|_, _| {})).unwrap();

    assert!(!handled);
    assert_eq!(mac.counters().rx_frames, 1);
    assert_eq!(mac.counters().rx_accepted, 0);
    assert_eq!(mac.counters().forwarded, 0);
}

#[test]
fn counters_record_a_forwarded_frame() {
    let mut mac = make_mac();
    mac.repeater_config_mut().mode = RepeaterMode::On;
    let repeater_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let repeater_hint = mac
        .identity(repeater_id)
        .unwrap()
        .identity()
        .public_key()
        .repeater_hint();

    let remote = DummyIdentity::new([0xAB; 32]);
    let pairwise = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    let group_key = GroupKey([0x5A; 32]);
    let group_hint = mac.crypto().derive_group_hint(&group_key);
    mac.add_group(group_key).unwrap();
    let group_keys = mac
        .groups()
        .lookup_by_hint(&group_hint)
        .next()
        .unwrap()
        .derived
        .clone();
    let source_route = [repeater_hint, RepeaterHint([0x21, 0x22])];
    let original = build_received_group_unicast_frame(
        &remote,
        &pairwise,
        &group_keys,
        &umsh_core::NodeHint([0x77, 0x66, 0x55]),
        b"hello",
        false,
        Some(&source_route),
    );
    mac.radio_mut().queue_received_frame(original.as_slice());

    assert!(block_on(mac.receive_one(|_, _| {})).unwrap());
    assert_eq!(mac.counters().rx_frames, 1);
    assert_eq!(mac.counters().rx_accepted, 1);
    assert_eq!(mac.counters().forwarded, 1);
    // Nothing about a repeat this node made was a policy refusal.
    assert_eq!(mac.counters().forward_dropped_policy, 0);
}

/// `forward_dropped_policy` counts the operator's settings turning a frame
/// away, and nothing else. Normal packet behavior must not inflate it.
#[test]
fn counters_record_only_administrator_policy_drops() {
    let mut repeater = make_mac();
    repeater.repeater_config_mut().mode = RepeaterMode::On;
    repeater.repeater_config_mut().min_rssi = Some(-70);
    repeater.repeater_config_mut().min_snr = Some(5);
    repeater
        .add_identity(DummyIdentity::new([0x10; 32]))
        .unwrap();

    // Noise first: undecodable, so no forwarding decision was ever made.
    repeater
        .radio_mut()
        .queue_received_frame(b"not a umsh frame");
    assert!(!block_on(repeater.receive_one(|_, _| {})).unwrap());
    assert_eq!(repeater.counters().forward_dropped_policy, 0);

    let remote = DummyIdentity::new([0xAB; 32]);
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    let dst = umsh_core::NodeHint([0x77, 0x66, 0x55]);
    let source_route: [RepeaterHint; 0] = [];

    // An exhausted flood budget is normal packet behavior, not policy.
    repeater.radio_mut().queue_received_unicast_with_thresholds(
        &remote,
        &keys,
        &dst,
        b"hello",
        false,
        7,
        Some((0, 0)),
        None,
        Some(&source_route),
        None,
        None,
    );
    assert!(!block_on(repeater.receive_one(|_, _| {})).unwrap());
    assert_eq!(repeater.counters().forward_dropped_policy, 0);

    // The packet's own SNR threshold rejects this reception. The local floor
    // would reject it too, but it is not the cause of the refusal.
    repeater.radio_mut().queue_received_unicast_with_thresholds(
        &remote,
        &keys,
        &dst,
        b"hello",
        false,
        8,
        Some((1, 0)),
        None,
        Some(&source_route),
        None,
        Some(20),
    );
    assert!(!block_on(repeater.receive_one(|_, _| {})).unwrap());
    assert_eq!(repeater.counters().forward_dropped_policy, 0);

    // This packet permits the measured SNR, but the administrator's local
    // floor rejects it. This is the policy drop.
    repeater.radio_mut().queue_received_unicast_with_thresholds(
        &remote,
        &keys,
        &dst,
        b"hello",
        false,
        9,
        Some((1, 0)),
        None,
        Some(&source_route),
        None,
        Some(-5),
    );
    assert!(!block_on(repeater.receive_one(|_, _| {})).unwrap());
    assert!(repeater.tx_queue_mut().pop_next().is_none());
    assert_eq!(repeater.counters().forward_dropped_policy, 1);
    assert_eq!(repeater.counters().forwarded, 0);
}

#[test]
fn drain_tx_queue_returns_when_cad_keeps_reporting_busy() {
    let mut mac = make_mac();
    mac.radio_mut().cad_responses.push_back(true).unwrap();
    mac.tx_queue_mut()
        .enqueue(TxPriority::Application, b"app", None, None)
        .unwrap();

    block_on(mac.drain_tx_queue(&mut |_, _| {})).unwrap();

    assert_eq!(mac.tx_queue().len(), 1);
    assert!(mac.radio().transmitted.is_empty());
    assert_eq!(mac.radio().cad_calls, 1);
}

#[test]
fn modeled_network_delivers_after_airtime_and_link_delay() {
    let clock = crate::test_support::DummyClock::new(0);
    let network = crate::test_support::ModeledNetwork::with_clock(clock.clone());
    let mut alice = network.add_radio_with_config(256, 100);
    let mut bob = network.add_radio_with_config(256, 100);
    network.set_link_profile(
        alice.id(),
        bob.id(),
        crate::test_support::ModeledLinkProfile {
            connected: true,
            base_rssi: -72,
            base_snr: Snr::from_decibels(6),
            rssi_jitter_dbm: 0,
            snr_jitter_centibels: 0,
            propagation_delay_ms: 25,
            drop_per_thousand: 0,
        },
    );

    block_on(alice.transmit(b"hello", TxOptions::default())).unwrap();

    let mut buf = [0u8; 16];
    assert!(matches!(poll_radio_once(&mut bob, &mut buf), Poll::Pending));

    network.advance_ms(124);
    assert!(matches!(poll_radio_once(&mut bob, &mut buf), Poll::Pending));

    network.advance_ms(1);
    let rx = match poll_radio_once(&mut bob, &mut buf) {
        Poll::Ready(Ok(rx)) => rx,
        Poll::Ready(Err(())) => panic!("expected successful delivery"),
        Poll::Pending => panic!("expected ready delivery"),
    };
    assert_eq!(rx.len, 5);
    assert_eq!(&buf[..rx.len], b"hello");
    assert_eq!(rx.rssi, -72);
    assert_eq!(rx.snr, Snr::from_decibels(6));
}

#[test]
fn modeled_network_reports_cad_busy_during_active_transmission() {
    let clock = crate::test_support::DummyClock::new(0);
    let network = crate::test_support::ModeledNetwork::with_clock(clock);
    let mut alice = network.add_radio_with_config(256, 100);
    let mut bob = network.add_radio_with_config(256, 100);
    network.connect_bidirectional(alice.id(), bob.id());

    block_on(alice.transmit(b"hello", TxOptions::default())).unwrap();
    let result = block_on(bob.transmit(
        b"retry",
        TxOptions {
            cad: umsh_hal::CadPolicy::Gate,
            power_dbm: None,
        },
    ));
    assert!(matches!(result, Err(TxError::CadTimeout)));
}

#[test]
fn modeled_network_drops_colliding_frames_and_respects_packet_loss() {
    let clock = crate::test_support::DummyClock::new(0);
    let network = crate::test_support::ModeledNetwork::with_clock(clock.clone());
    network.reseed(1);
    let mut alice = network.add_radio_with_config(256, 100);
    let mut bob = network.add_radio_with_config(256, 100);
    let mut carol = network.add_radio_with_config(256, 100);
    network.connect(alice.id(), carol.id());
    network.connect(bob.id(), carol.id());

    block_on(alice.transmit(b"from-alice", TxOptions::default())).unwrap();
    block_on(bob.transmit(b"from-bob", TxOptions::default())).unwrap();

    network.advance_ms(100);
    let mut buf = [0u8; 32];
    assert!(matches!(
        poll_radio_once(&mut carol, &mut buf),
        Poll::Pending
    ));

    let mut dave = network.add_radio_with_config(256, 100);
    network.set_link_profile(
        alice.id(),
        dave.id(),
        crate::test_support::ModeledLinkProfile {
            connected: true,
            drop_per_thousand: 1000,
            ..crate::test_support::ModeledLinkProfile::connected()
        },
    );
    block_on(alice.transmit(b"lost", TxOptions::default())).unwrap();
    network.advance_ms(100);
    assert!(matches!(
        poll_radio_once(&mut dave, &mut buf),
        Poll::Pending
    ));
}

#[test]
fn modeled_seven_hop_line_learns_and_uses_source_routes_end_to_end() {
    let mut scenario = build_modeled_line_scenario(8);
    install_endpoint_pairwise_keys(&mut scenario);

    let alice = 0usize;
    let bob = scenario.keys.len() - 1;
    let line_hops = u8::try_from(bob - alice).unwrap();
    let first_receipt = {
        let mut alice_mac = scenario.macs[alice].borrow_mut();
        alice_mac
            .queue_unicast(
                scenario.identity_ids[alice],
                &scenario.keys[bob],
                b"hello-7hop",
                &SendOptions::default()
                    .with_ack_requested(true)
                    .with_flood_hops(line_hops)
                    .with_trace(),
            )
            .unwrap()
            .unwrap()
    };

    let bob_first_delivery = Cell::new(0usize);
    pump_modeled_until(
        &scenario.network,
        &scenario.macs,
        25,
        800,
        |node_index, _, event| {
            if node_index != bob {
                return;
            }
            let Some(packet) = received_of_type(event, PacketType::Unicast) else {
                return;
            };
            if packet.payload_bytes() == b"hello-7hop" {
                bob_first_delivery.set(bob_first_delivery.get() + 1);
            }
        },
        || {
            bob_first_delivery.get() == 1
                && scenario.macs[alice]
                    .borrow()
                    .identity(scenario.identity_ids[alice])
                    .unwrap()
                    .pending_ack(&first_receipt)
                    .is_none()
        },
        "bob should receive the initial flooded hello across seven hops",
    );

    let (alice_peer_id, _) = scenario.macs[bob]
        .borrow()
        .peer_registry()
        .lookup_by_key(&scenario.keys[alice])
        .unwrap();
    let learned_route_to_alice = scenario.macs[bob]
        .borrow()
        .peer_registry()
        .get(alice_peer_id)
        .unwrap()
        .route
        .clone();
    assert!(matches!(
        learned_route_to_alice,
        Some(CachedRoute::Source(route)) if route.len() == 6
    ));

    let reply_receipt = {
        let mut bob_mac = scenario.macs[bob].borrow_mut();
        bob_mac
            .queue_unicast(
                scenario.identity_ids[bob],
                &scenario.keys[alice],
                b"reply-7hop",
                &SendOptions::default()
                    .with_ack_requested(true)
                    .no_flood()
                    .with_trace(),
            )
            .unwrap()
            .unwrap()
    };
    let alice_reply_delivery = Cell::new(0usize);
    pump_modeled_until(
        &scenario.network,
        &scenario.macs,
        25,
        800,
        |node_index, _, event| {
            if node_index != alice {
                return;
            }
            let Some(packet) = received_of_type(event, PacketType::Unicast) else {
                return;
            };
            if packet.payload_bytes() == b"reply-7hop" {
                alice_reply_delivery.set(alice_reply_delivery.get() + 1);
            }
        },
        || {
            alice_reply_delivery.get() == 1
                && scenario.macs[bob]
                    .borrow()
                    .identity(scenario.identity_ids[bob])
                    .unwrap()
                    .pending_ack(&reply_receipt)
                    .is_none()
        },
        "alice should receive bob's source-routed reply across seven hops",
    );

    let (bob_peer_id, _) = scenario.macs[alice]
        .borrow()
        .peer_registry()
        .lookup_by_key(&scenario.keys[bob])
        .unwrap();
    let learned_route_to_bob = scenario.macs[alice]
        .borrow()
        .peer_registry()
        .get(bob_peer_id)
        .unwrap()
        .route
        .clone();
    assert!(matches!(
        learned_route_to_bob,
        Some(CachedRoute::Source(route)) if route.len() == 6
    ));

    let midpoint = 3usize;
    let alice_broadcast_delivery = Cell::new(0usize);
    let bob_broadcast_delivery = Cell::new(0usize);
    {
        let mut midpoint_mac = scenario.macs[midpoint].borrow_mut();
        midpoint_mac
            .queue_broadcast(
                scenario.identity_ids[midpoint],
                b"mid-broadcast",
                &SendOptions::default().unencrypted().with_flood_hops(4),
            )
            .unwrap();
    }
    pump_modeled_until(
        &scenario.network,
        &scenario.macs,
        25,
        800,
        |node_index, _, event| {
            let Some(packet) = received_of_type(event, PacketType::Broadcast) else {
                return;
            };
            if packet.payload_bytes() != b"mid-broadcast" {
                return;
            }
            if node_index == alice {
                alice_broadcast_delivery.set(alice_broadcast_delivery.get() + 1);
            }
            if node_index == bob {
                bob_broadcast_delivery.set(bob_broadcast_delivery.get() + 1);
            }
        },
        || alice_broadcast_delivery.get() == 1 && bob_broadcast_delivery.get() == 1,
        "a midpoint broadcast should coexist with learned-route traffic across the line",
    );

    let follow_up_receipt = {
        let mut alice_mac = scenario.macs[alice].borrow_mut();
        alice_mac
            .queue_unicast(
                scenario.identity_ids[alice],
                &scenario.keys[bob],
                b"follow-up-7hop",
                &SendOptions::default().with_ack_requested(true).no_flood(),
            )
            .unwrap()
            .unwrap()
    };
    let bob_follow_up_delivery = Cell::new(0usize);
    pump_modeled_until(
        &scenario.network,
        &scenario.macs,
        25,
        800,
        |node_index, _, event| {
            if node_index != bob {
                return;
            }
            let Some(packet) = received_of_type(event, PacketType::Unicast) else {
                return;
            };
            if packet.payload_bytes() == b"follow-up-7hop" {
                bob_follow_up_delivery.set(bob_follow_up_delivery.get() + 1);
            }
        },
        || {
            bob_follow_up_delivery.get() == 1
                && scenario.macs[alice]
                    .borrow()
                    .identity(scenario.identity_ids[alice])
                    .unwrap()
                    .pending_ack(&follow_up_receipt)
                    .is_none()
        },
        "bob should receive alice's cached-route follow-up without flood routing",
    );
}

#[test]
fn modeled_route_retry_recovers_after_mid_route_break_via_alternate_repeaters() {
    let mut scenario = build_modeled_line_scenario(10);
    let alice = 0usize;
    let bob = 7usize;
    let alt_a = 8usize;
    let alt_b = 9usize;
    let direct_left = 3usize;
    let direct_right = 4usize;
    install_pairwise_keys_between(&mut scenario, alice, bob);

    let bob_prime_delivery = Cell::new(0usize);
    {
        let mut alice_mac = scenario.macs[alice].borrow_mut();
        alice_mac
            .queue_unicast(
                scenario.identity_ids[alice],
                &scenario.keys[bob],
                b"prime-route",
                &SendOptions::default().with_flood_hops(8).with_trace(),
            )
            .unwrap();
    }
    pump_modeled_until(
        &scenario.network,
        &scenario.macs,
        25,
        1000,
        |node_index, _, event| {
            if node_index != bob {
                return;
            }
            let Some(packet) = received_of_type(event, PacketType::Unicast) else {
                return;
            };
            if packet.payload_bytes() == b"prime-route" {
                bob_prime_delivery.set(bob_prime_delivery.get() + 1);
            }
        },
        || bob_prime_delivery.get() == 1,
        "bob should receive the initial route-discovery packet",
    );

    let alice_prime_reply_delivery = Cell::new(0usize);
    {
        let mut bob_mac = scenario.macs[bob].borrow_mut();
        bob_mac
            .queue_unicast(
                scenario.identity_ids[bob],
                &scenario.keys[alice],
                b"prime-reply",
                &SendOptions::default().no_flood().with_trace(),
            )
            .unwrap();
    }
    pump_modeled_until(
        &scenario.network,
        &scenario.macs,
        25,
        1000,
        |node_index, _, event| {
            if node_index != alice {
                return;
            }
            let Some(packet) = received_of_type(event, PacketType::Unicast) else {
                return;
            };
            if packet.payload_bytes() == b"prime-reply" {
                alice_prime_reply_delivery.set(alice_prime_reply_delivery.get() + 1);
            }
        },
        || alice_prime_reply_delivery.get() == 1,
        "alice should receive the priming reply over the learned source route",
    );

    disconnect_modeled_bidirectional(
        &scenario.network,
        scenario.radio_ids[direct_left],
        scenario.radio_ids[direct_right],
    );
    connect_modeled_bidirectional(
        &scenario.network,
        scenario.radio_ids[direct_left],
        scenario.radio_ids[alt_a],
    );
    connect_modeled_bidirectional(
        &scenario.network,
        scenario.radio_ids[alt_a],
        scenario.radio_ids[alt_b],
    );
    connect_modeled_bidirectional(
        &scenario.network,
        scenario.radio_ids[alt_b],
        scenario.radio_ids[direct_right],
    );

    let route_retry_seen = Cell::new(false);
    let ack_timeout_seen = Cell::new(false);
    let bob_recovered_delivery = Cell::new(0usize);
    let receipt = {
        let mut alice_mac = scenario.macs[alice].borrow_mut();
        alice_mac
            .queue_unicast(
                scenario.identity_ids[alice],
                &scenario.keys[bob],
                b"recover-via-route-retry",
                &SendOptions::default()
                    .with_ack_requested(true)
                    .with_flood_hops(8),
            )
            .unwrap()
            .unwrap()
    };
    pump_modeled_until(
        &scenario.network,
        &scenario.macs,
        25,
        2400,
        |node_index, identity_id, event| {
            if node_index == bob
                && let Some(packet) = received_of_type(event, PacketType::Unicast)
                && packet.payload_bytes() == b"recover-via-route-retry"
            {
                bob_recovered_delivery.set(bob_recovered_delivery.get() + 1);
                if packet.options().route_retry() {
                    route_retry_seen.set(true);
                }
            }
            if node_index == alice
                && let MacEventRef::AckTimeout {
                    receipt: timed_out, ..
                } = event
                && identity_id == scenario.identity_ids[alice]
                && *timed_out == receipt
            {
                ack_timeout_seen.set(true);
            }
        },
        || {
            bob_recovered_delivery.get() == 1
                && scenario.macs[alice]
                    .borrow()
                    .identity(scenario.identity_ids[alice])
                    .unwrap()
                    .pending_ack(&receipt)
                    .is_none()
        },
        "route retry should recover delivery over the alternate repeater branch",
    );

    assert!(route_retry_seen.get());
    assert!(!ack_timeout_seen.get());
    assert_eq!(bob_recovered_delivery.get(), 1);
}

#[test]
fn modeled_parallel_paths_prefer_reaching_branch_for_route_learning() {
    // Diamond topology:
    // Alice -> reaching -> Bob
    // Alice -> crowding -> Bob
    //
    // Both branches hear Alice cleanly, but the crowding one sits close enough
    // that its forward would mostly re-cover Alice's own footprint, so it waits.
    // The initial flooded packet arrives either way; the trace route Bob learns
    // back to Alice should follow the branch that transmitted first.
    let mut scenario = build_modeled_line_scenario(4);
    let alice = 0usize;
    let reaching = 1usize;
    let crowding = 2usize;
    let bob = 3usize;
    install_pairwise_keys_between(&mut scenario, alice, bob);

    disconnect_modeled_bidirectional(
        &scenario.network,
        scenario.radio_ids[reaching],
        scenario.radio_ids[crowding],
    );
    connect_modeled_bidirectional_with_profile(
        &scenario.network,
        scenario.radio_ids[alice],
        scenario.radio_ids[reaching],
        crate::test_support::ModeledLinkProfile {
            connected: true,
            base_rssi: -92,
            base_snr: Snr::from_decibels(6),
            rssi_jitter_dbm: 0,
            snr_jitter_centibels: 0,
            propagation_delay_ms: 2,
            drop_per_thousand: 0,
        },
    );
    connect_modeled_bidirectional_with_profile(
        &scenario.network,
        scenario.radio_ids[reaching],
        scenario.radio_ids[bob],
        crate::test_support::ModeledLinkProfile {
            connected: true,
            base_rssi: -90,
            base_snr: Snr::from_decibels(6),
            rssi_jitter_dbm: 0,
            snr_jitter_centibels: 0,
            propagation_delay_ms: 2,
            drop_per_thousand: 0,
        },
    );
    connect_modeled_bidirectional_with_profile(
        &scenario.network,
        scenario.radio_ids[alice],
        scenario.radio_ids[crowding],
        crate::test_support::ModeledLinkProfile {
            connected: true,
            base_rssi: -55,
            base_snr: Snr::from_decibels(15),
            rssi_jitter_dbm: 0,
            snr_jitter_centibels: 0,
            propagation_delay_ms: 2,
            drop_per_thousand: 0,
        },
    );
    connect_modeled_bidirectional_with_profile(
        &scenario.network,
        scenario.radio_ids[crowding],
        scenario.radio_ids[bob],
        crate::test_support::ModeledLinkProfile {
            connected: true,
            base_rssi: -55,
            base_snr: Snr::from_decibels(15),
            rssi_jitter_dbm: 0,
            snr_jitter_centibels: 0,
            propagation_delay_ms: 2,
            drop_per_thousand: 0,
        },
    );
    connect_modeled_bidirectional_with_profile(
        &scenario.network,
        scenario.radio_ids[reaching],
        scenario.radio_ids[crowding],
        crate::test_support::ModeledLinkProfile {
            connected: true,
            base_rssi: -70,
            base_snr: Snr::from_decibels(10),
            rssi_jitter_dbm: 0,
            snr_jitter_centibels: 0,
            propagation_delay_ms: 1,
            drop_per_thousand: 0,
        },
    );

    let receipt = {
        let mut alice_mac = scenario.macs[alice].borrow_mut();
        alice_mac
            .queue_unicast(
                scenario.identity_ids[alice],
                &scenario.keys[bob],
                b"parallel-paths",
                &SendOptions::default()
                    .with_ack_requested(true)
                    .with_flood_hops(3)
                    .with_trace(),
            )
            .unwrap()
            .unwrap()
    };
    let delivered = Cell::new(0usize);
    pump_modeled_until(
        &scenario.network,
        &scenario.macs,
        25,
        600,
        |node_index, _, event| {
            if node_index != bob {
                return;
            }
            let Some(packet) = received_of_type(event, PacketType::Unicast) else {
                return;
            };
            if packet.payload_bytes() == b"parallel-paths" {
                delivered.set(delivered.get() + 1);
            }
        },
        || {
            delivered.get() == 1
                && scenario.macs[alice]
                    .borrow()
                    .identity(scenario.identity_ids[alice])
                    .unwrap()
                    .pending_ack(&receipt)
                    .is_none()
        },
        "bob should receive the initial packet across the reaching branch",
    );

    let (alice_peer_id, _) = scenario.macs[bob]
        .borrow()
        .peer_registry()
        .lookup_by_key(&scenario.keys[alice])
        .unwrap();
    let learned_route = scenario.macs[bob]
        .borrow()
        .peer_registry()
        .get(alice_peer_id)
        .unwrap()
        .route
        .clone();
    let reaching_hint = scenario.macs[reaching]
        .borrow()
        .identity(scenario.identity_ids[reaching])
        .unwrap()
        .identity()
        .public_key()
        .repeater_hint();
    assert_eq!(
        learned_route,
        Some(CachedRoute::Source(
            heapless::Vec::from_slice(&[reaching_hint]).unwrap()
        ))
    );
}

#[test]
fn modeled_asymmetric_links_still_support_bidirectional_exchange() {
    // Same four-node line, but each hop has noticeably different forward and
    // reverse quality. This checks that the mesh does not silently assume
    // symmetric link quality.
    let mut scenario = build_modeled_line_scenario(4);
    let alice = 0usize;
    let bob = 3usize;
    install_pairwise_keys_between(&mut scenario, alice, bob);

    scenario.network.set_link_profile(
        scenario.radio_ids[0],
        scenario.radio_ids[1],
        crate::test_support::ModeledLinkProfile {
            connected: true,
            base_rssi: -62,
            base_snr: Snr::from_decibels(12),
            rssi_jitter_dbm: 0,
            snr_jitter_centibels: 0,
            propagation_delay_ms: 2,
            drop_per_thousand: 0,
        },
    );
    scenario.network.set_link_profile(
        scenario.radio_ids[1],
        scenario.radio_ids[0],
        crate::test_support::ModeledLinkProfile {
            connected: true,
            base_rssi: -83,
            base_snr: Snr::from_decibels(1),
            rssi_jitter_dbm: 0,
            snr_jitter_centibels: 0,
            propagation_delay_ms: 5,
            drop_per_thousand: 0,
        },
    );
    scenario.network.set_link_profile(
        scenario.radio_ids[1],
        scenario.radio_ids[2],
        crate::test_support::ModeledLinkProfile {
            connected: true,
            base_rssi: -66,
            base_snr: Snr::from_decibels(8),
            rssi_jitter_dbm: 0,
            snr_jitter_centibels: 0,
            propagation_delay_ms: 3,
            drop_per_thousand: 0,
        },
    );
    scenario.network.set_link_profile(
        scenario.radio_ids[2],
        scenario.radio_ids[1],
        crate::test_support::ModeledLinkProfile {
            connected: true,
            base_rssi: -81,
            base_snr: Snr::from_decibels(2),
            rssi_jitter_dbm: 0,
            snr_jitter_centibels: 0,
            propagation_delay_ms: 6,
            drop_per_thousand: 0,
        },
    );
    scenario.network.set_link_profile(
        scenario.radio_ids[2],
        scenario.radio_ids[3],
        crate::test_support::ModeledLinkProfile {
            connected: true,
            base_rssi: -64,
            base_snr: Snr::from_decibels(10),
            rssi_jitter_dbm: 0,
            snr_jitter_centibels: 0,
            propagation_delay_ms: 2,
            drop_per_thousand: 0,
        },
    );
    scenario.network.set_link_profile(
        scenario.radio_ids[3],
        scenario.radio_ids[2],
        crate::test_support::ModeledLinkProfile {
            connected: true,
            base_rssi: -85,
            base_snr: Snr::from_decibels(0),
            rssi_jitter_dbm: 0,
            snr_jitter_centibels: 0,
            propagation_delay_ms: 6,
            drop_per_thousand: 0,
        },
    );

    let first_receipt = {
        let mut alice_mac = scenario.macs[alice].borrow_mut();
        alice_mac
            .queue_unicast(
                scenario.identity_ids[alice],
                &scenario.keys[bob],
                b"asymmetric-forward",
                &SendOptions::default()
                    .with_ack_requested(true)
                    .with_flood_hops(4)
                    .with_trace(),
            )
            .unwrap()
            .unwrap()
    };
    let bob_first = Cell::new(0usize);
    pump_modeled_until(
        &scenario.network,
        &scenario.macs,
        25,
        900,
        |node_index, _, event| {
            if node_index != bob {
                return;
            }
            let Some(packet) = received_of_type(event, PacketType::Unicast) else {
                return;
            };
            if packet.payload_bytes() == b"asymmetric-forward" {
                bob_first.set(bob_first.get() + 1);
            }
        },
        || {
            bob_first.get() == 1
                && scenario.macs[alice]
                    .borrow()
                    .identity(scenario.identity_ids[alice])
                    .unwrap()
                    .pending_ack(&first_receipt)
                    .is_none()
        },
        "alice should still complete an acked exchange over asymmetric links",
    );

    let reply_receipt = {
        let mut bob_mac = scenario.macs[bob].borrow_mut();
        bob_mac
            .queue_unicast(
                scenario.identity_ids[bob],
                &scenario.keys[alice],
                b"asymmetric-reply",
                &SendOptions::default()
                    .with_ack_requested(true)
                    .no_flood()
                    .with_trace(),
            )
            .unwrap()
            .unwrap()
    };
    let alice_reply = Cell::new(0usize);
    pump_modeled_until(
        &scenario.network,
        &scenario.macs,
        25,
        900,
        |node_index, _, event| {
            if node_index != alice {
                return;
            }
            let Some(packet) = received_of_type(event, PacketType::Unicast) else {
                return;
            };
            if packet.payload_bytes() == b"asymmetric-reply" {
                alice_reply.set(alice_reply.get() + 1);
            }
        },
        || {
            alice_reply.get() == 1
                && scenario.macs[bob]
                    .borrow()
                    .identity(scenario.identity_ids[bob])
                    .unwrap()
                    .pending_ack(&reply_receipt)
                    .is_none()
        },
        "bob should also complete the reverse acked exchange over the same asymmetric line",
    );
}

#[test]
fn modeled_dense_repeater_neighborhood_prefers_one_of_the_best_candidates() {
    // Alice and Bob have four candidate relays between them. Two hear Alice
    // cleanly but faintly—the ones whose forward covers new ground—and two
    // sit right on top of her, loud enough that repeating buys little reach.
    // Flood learning should settle on one of the reaching pair.
    let clock = crate::test_support::DummyClock::new(0);
    let network = crate::test_support::ModeledNetwork::with_clock(clock.clone());
    let mut macs = Vec::new();
    let mut identity_ids = Vec::new();
    let mut keys = Vec::new();
    let mut radio_ids = Vec::new();
    for index in 0..6 {
        let radio = network.add_radio_with_config(256, 50);
        radio_ids.push(radio.id());
        let mut mac = crate::test_support::make_modeled_test_mac(radio, clock.clone());
        mac.repeater_config_mut().mode = (1..=4).contains(&index).into();
        let id = mac
            .add_identity(crate::test_support::DummyIdentity::new(
                [0x30u8.wrapping_add(index as u8); 32],
            ))
            .unwrap();
        identity_ids.push(id);
        keys.push(*mac.identity(id).unwrap().identity().public_key());
        macs.push(RefCell::new(mac));
    }

    for repeater in 1..=4 {
        let profile = if repeater <= 2 {
            // Clean and faint: full quality, little of the signal term.
            crate::test_support::ModeledLinkProfile {
                connected: true,
                base_rssi: -88,
                base_snr: Snr::from_decibels(8),
                rssi_jitter_dbm: 0,
                snr_jitter_centibels: 0,
                propagation_delay_ms: 2,
                drop_per_thousand: 0,
            }
        } else {
            // Clean and loud: the signal term saturates and the forward waits.
            crate::test_support::ModeledLinkProfile {
                connected: true,
                base_rssi: -55,
                base_snr: Snr::from_decibels(15),
                rssi_jitter_dbm: 0,
                snr_jitter_centibels: 0,
                propagation_delay_ms: 2,
                drop_per_thousand: 0,
            }
        };
        connect_modeled_bidirectional_with_profile(
            &network,
            radio_ids[0],
            radio_ids[repeater],
            profile,
        );
        connect_modeled_bidirectional_with_profile(
            &network,
            radio_ids[repeater],
            radio_ids[5],
            profile,
        );
    }
    for left in 1..=4 {
        for right in (left + 1)..=4 {
            connect_modeled_bidirectional_with_profile(
                &network,
                radio_ids[left],
                radio_ids[right],
                crate::test_support::ModeledLinkProfile {
                    connected: true,
                    base_rssi: -57,
                    base_snr: Snr::from_decibels(15),
                    rssi_jitter_dbm: 0,
                    snr_jitter_centibels: 0,
                    propagation_delay_ms: 1,
                    drop_per_thousand: 0,
                },
            );
        }
    }

    let pairwise = PairwiseKeys {
        k_enc: [0x21; 32],
        k_mic: [0x42; 32],
    };
    {
        let mut alice_mac = macs[0].borrow_mut();
        let peer_id = alice_mac.add_peer(keys[5]).unwrap();
        alice_mac
            .install_pairwise_keys(identity_ids[0], peer_id, pairwise.clone())
            .unwrap();
    }
    {
        let mut bob_mac = macs[5].borrow_mut();
        let peer_id = bob_mac.add_peer(keys[0]).unwrap();
        bob_mac
            .install_pairwise_keys(identity_ids[5], peer_id, pairwise)
            .unwrap();
    }

    let receipt = {
        let mut alice_mac = macs[0].borrow_mut();
        alice_mac
            .queue_unicast(
                identity_ids[0],
                &keys[5],
                b"dense-neighborhood",
                &SendOptions::default()
                    .with_ack_requested(true)
                    .with_flood_hops(3)
                    .with_trace(),
            )
            .unwrap()
            .unwrap()
    };
    let bob_delivery = Cell::new(0usize);
    // The route Bob learns from the *delivering* copy is what the contention
    // window decides. Later flood copies of the same packet keep arriving, and
    // one that lands outside the re-ack holdoff is re-acknowledged and teaches
    // its own path, so the registry read after the exchange settles reflects
    // whichever repeater forwarded last—not which one won the race.
    let delivering_trace = RefCell::new(None::<heapless::Vec<RepeaterHint, 16>>);
    pump_modeled_until(
        &network,
        &macs,
        25,
        700,
        |node_index, _, event| {
            if node_index != 5 {
                return;
            }
            let Some(packet) = received_of_type(event, PacketType::Unicast) else {
                return;
            };
            if packet.payload_bytes() == b"dense-neighborhood" {
                if bob_delivery.get() == 0 {
                    let trace = packet
                        .trace()
                        .and_then(|trace| trace.complete_hints().map(Iterator::collect))
                        .expect("the delivered copy carries its accumulated trace");
                    *delivering_trace.borrow_mut() = Some(trace);
                }
                bob_delivery.set(bob_delivery.get() + 1);
            }
        },
        || {
            bob_delivery.get() == 1
                && macs[0]
                    .borrow()
                    .identity(identity_ids[0])
                    .unwrap()
                    .pending_ack(&receipt)
                    .is_none()
        },
        "one of the reaching candidate repeaters should carry the first route-learning packet",
    );

    let (alice_peer_id, _) = macs[5]
        .borrow()
        .peer_registry()
        .lookup_by_key(&keys[0])
        .unwrap();
    let learned_route = macs[5]
        .borrow()
        .peer_registry()
        .get(alice_peer_id)
        .unwrap()
        .route
        .clone();
    let reaching_hints = [
        macs[1]
            .borrow()
            .identity(identity_ids[1])
            .unwrap()
            .identity()
            .public_key()
            .repeater_hint(),
        macs[2]
            .borrow()
            .identity(identity_ids[2])
            .unwrap()
            .identity()
            .public_key()
            .repeater_hint(),
    ];
    let delivering_trace = delivering_trace.borrow().clone().unwrap();
    let delivering_hint = delivering_trace[0];
    assert_eq!(delivering_trace.len(), 1);
    assert!(
        reaching_hints.contains(&delivering_hint),
        "packet was delivered via {delivering_hint:?}, expected one of {reaching_hints:?}"
    );
    // Whichever copy taught it last, a one-hop route is all any of these
    // candidates can offer.
    assert!(matches!(
        learned_route,
        Some(CachedRoute::Source(route)) if route.len() == 1
    ));
}

#[test]
fn modeled_unknown_multicast_senders_deliver_unique_messages_without_peer_registry_entries() {
    // Two senders share a group with a receiver across repeaters, but the
    // receiver never registers them as peers. Group delivery should still work.
    let mut scenario = build_modeled_line_scenario(4);
    let sender_a = 0usize;
    let sender_b = 1usize;
    let receiver = 3usize;
    let group_key = install_group_on_all(&mut scenario, GroupKey([0x7B; 32]));

    {
        let mut sender_mac = scenario.macs[sender_a].borrow_mut();
        sender_mac
            .queue_multicast(
                scenario.identity_ids[sender_a],
                &group_key,
                b"group-from-a",
                &SendOptions::default(),
            )
            .unwrap();
    }
    {
        let mut sender_mac = scenario.macs[sender_b].borrow_mut();
        sender_mac
            .queue_multicast(
                scenario.identity_ids[sender_b],
                &group_key,
                b"group-from-b",
                &SendOptions::default(),
            )
            .unwrap();
    }

    let seen = RefCell::new(std::collections::BTreeSet::new());
    pump_modeled_until(
        &scenario.network,
        &scenario.macs,
        25,
        700,
        |node_index, _, event| {
            if node_index != receiver {
                return;
            }
            let Some(packet) = received_of_type(event, PacketType::Multicast) else {
                return;
            };
            seen.borrow_mut().insert((
                packet
                    .from_hint()
                    .expect("multicast source hint should be present")
                    .0,
                packet.payload_bytes().to_vec(),
            ));
        },
        || seen.borrow().len() == 2,
        "receiver should accept multicast from unknown senders without peer registration",
    );
    assert!(
        scenario.macs[receiver]
            .borrow()
            .peer_registry()
            .lookup_by_key(&scenario.keys[sender_a])
            .is_none()
    );
    assert!(
        scenario.macs[receiver]
            .borrow()
            .peer_registry()
            .lookup_by_key(&scenario.keys[sender_b])
            .is_none()
    );
}

/// A six-node line where Alice (node 0) and Bob (node 5) have learned
/// routes in both directions, after which Alice "restarts": its frame
/// counter rewinds far behind the baseline Bob holds for it.
fn modeled_line_with_restarted_alice() -> ModeledScenario {
    let mut scenario = build_modeled_line_scenario(6);
    let alice = 0usize;
    let bob = 5usize;
    install_pairwise_keys_between(&mut scenario, alice, bob);

    let prime_receipt = {
        let mut alice_mac = scenario.macs[alice].borrow_mut();
        alice_mac
            .queue_unicast(
                scenario.identity_ids[alice],
                &scenario.keys[bob],
                b"prime-counter-route",
                &SendOptions::default()
                    .with_ack_requested(true)
                    .with_flood_hops(6)
                    .with_trace(),
            )
            .unwrap()
            .unwrap()
    };
    let bob_prime = Cell::new(0usize);
    pump_modeled_until(
        &scenario.network,
        &scenario.macs,
        25,
        900,
        |node_index, _, event| {
            if node_index != bob {
                return;
            }
            let Some(packet) = received_of_type(event, PacketType::Unicast) else {
                return;
            };
            if packet.payload_bytes() == b"prime-counter-route" {
                bob_prime.set(bob_prime.get() + 1);
            }
        },
        || {
            bob_prime.get() == 1
                && scenario.macs[alice]
                    .borrow()
                    .identity(scenario.identity_ids[alice])
                    .unwrap()
                    .pending_ack(&prime_receipt)
                    .is_none()
        },
        "the priming packet should establish the route before the restart simulation",
    );

    let prime_reply_receipt = {
        let mut bob_mac = scenario.macs[bob].borrow_mut();
        bob_mac
            .queue_unicast(
                scenario.identity_ids[bob],
                &scenario.keys[alice],
                b"prime-counter-reply",
                &SendOptions::default()
                    .with_ack_requested(true)
                    .no_flood()
                    .with_trace(),
            )
            .unwrap()
            .unwrap()
    };
    let alice_prime_reply = Cell::new(0usize);
    pump_modeled_until(
        &scenario.network,
        &scenario.macs,
        25,
        900,
        |node_index, _, event| {
            if node_index != alice {
                return;
            }
            let Some(packet) = received_of_type(event, PacketType::Unicast) else {
                return;
            };
            if packet.payload_bytes() == b"prime-counter-reply" {
                alice_prime_reply.set(alice_prime_reply.get() + 1);
            }
        },
        || {
            alice_prime_reply.get() == 1
                && scenario.macs[bob]
                    .borrow()
                    .identity(scenario.identity_ids[bob])
                    .unwrap()
                    .pending_ack(&prime_reply_receipt)
                    .is_none()
        },
        "the reply should teach alice a cached route back to bob before the restart simulation",
    );

    scenario.macs[alice]
        .borrow_mut()
        .identity_mut(scenario.identity_ids[alice])
        .unwrap()
        .load_persisted_counter(0);
    scenario.macs[alice]
        .borrow_mut()
        .identity_mut(scenario.identity_ids[alice])
        .unwrap()
        .set_frame_counter(1);

    scenario
}

#[test]
fn modeled_multihop_counter_resync_routes_echo_request_and_response() {
    // After Alice's restart, a frame that asks for no ack can't be vouched
    // for, so Bob probes with a routed Echo Request and Alice answers with
    // a routed Echo Response. What becomes of the frame that provoked the
    // probe is covered in
    // `receive_one_resynchronizes_peer_counter_after_out_of_window_restart`.
    let scenario = modeled_line_with_restarted_alice();
    let alice = 0usize;
    let bob = 5usize;
    {
        let mut alice_mac = scenario.macs[alice].borrow_mut();
        alice_mac
            .queue_unicast(
                scenario.identity_ids[alice],
                &scenario.keys[bob],
                b"after-restart",
                &SendOptions::default().with_flood_hops(6),
            )
            .unwrap();
    };
    let alice_echo_requests = Cell::new(0usize);
    let bob_echo_responses = Cell::new(0usize);
    pump_modeled_until(
        &scenario.network,
        &scenario.macs,
        25,
        1400,
        |node_index, _, event| {
            let Some(packet) = received_of_type(event, PacketType::Unicast) else {
                return;
            };
            match packet.payload_bytes() {
                [payload_type, 4, ..]
                    if node_index == alice && *payload_type == PayloadType::MacCommand as u8 =>
                {
                    alice_echo_requests.set(alice_echo_requests.get() + 1);
                }
                [payload_type, 5, ..]
                    if node_index == bob && *payload_type == PayloadType::MacCommand as u8 =>
                {
                    bob_echo_responses.set(bob_echo_responses.get() + 1);
                }
                _ => {}
            }
        },
        || alice_echo_requests.get() >= 1 && bob_echo_responses.get() >= 1,
        "the multi-hop resync exchange should carry both the Echo Request and the Echo Response",
    );
}

#[test]
fn modeled_multihop_verify_frame_delivers_the_frame_that_found_the_gap() {
    // After Alice's restart, a frame that asks for an ack is held by Bob
    // while Alice vouches for it across the line: Verify Frame out, Frame
    // Verified back. Bob takes the frame once, and Alice hears its send
    // acknowledged rather than timed out.
    let scenario = modeled_line_with_restarted_alice();
    let alice = 0usize;
    let bob = 5usize;
    let receipt = {
        let mut alice_mac = scenario.macs[alice].borrow_mut();
        alice_mac
            .queue_unicast(
                scenario.identity_ids[alice],
                &scenario.keys[bob],
                b"after-restart",
                &SendOptions::default()
                    .with_ack_requested(true)
                    .with_flood_hops(6),
            )
            .unwrap()
            .unwrap()
    };
    let bob_deliveries = Cell::new(0usize);
    let resync_commands_delivered = Cell::new(0usize);
    let alice_acked = Cell::new(false);
    let alice_timed_out = Cell::new(false);
    pump_modeled_until(
        &scenario.network,
        &scenario.macs,
        25,
        1400,
        |node_index, _, event| {
            match event {
                MacEventRef::AckReceived { receipt: acked, .. }
                    if node_index == alice && *acked == receipt =>
                {
                    alice_acked.set(true);
                }
                MacEventRef::AckTimeout {
                    receipt: failed, ..
                } if node_index == alice && *failed == receipt => {
                    alice_timed_out.set(true);
                }
                _ => {}
            }
            let Some(packet) = received_of_type(event, PacketType::Unicast) else {
                return;
            };
            match packet.payload_bytes() {
                b"after-restart" if node_index == bob => {
                    bob_deliveries.set(bob_deliveries.get() + 1);
                }
                [payload_type, 12 | 13, ..] if *payload_type == PayloadType::MacCommand as u8 => {
                    resync_commands_delivered.set(resync_commands_delivered.get() + 1);
                }
                _ => {}
            }
        },
        || alice_acked.get(),
        "the frame alice sent after restarting should be vouched for and acknowledged",
    );
    // Let the line settle for a few seconds: late flood copies of the frame
    // must not be taken again, and nothing may report the send as failed.
    let settle_checks = Cell::new(0usize);
    pump_modeled_until(
        &scenario.network,
        &scenario.macs,
        25,
        1000,
        |node_index, _, event| {
            if let MacEventRef::AckTimeout {
                receipt: failed, ..
            } = event
                && node_index == alice
                && *failed == receipt
            {
                alice_timed_out.set(true);
            }
            if node_index == bob
                && received_of_type(event, PacketType::Unicast)
                    .is_some_and(|packet| packet.payload_bytes() == b"after-restart")
            {
                bob_deliveries.set(bob_deliveries.get() + 1);
            }
        },
        || {
            // Asked twice a step.
            settle_checks.set(settle_checks.get() + 1);
            settle_checks.get() > 600
        },
        "the line to settle",
    );
    assert_eq!(bob_deliveries.get(), 1);
    assert!(!alice_timed_out.get());
    assert_eq!(resync_commands_delivered.get(), 0);
}

#[test]
fn modeled_mixed_packet_classes_coexist_on_the_same_mesh() {
    // Exercise several packet classes on the same four-node line without
    // changing topology or installed state between phases. Staging the sends
    // keeps the assertions easy to read while still proving that the classes
    // can coexist in one mesh.
    let mut scenario = build_modeled_line_scenario(4);
    let alice = 0usize;
    let bob = 3usize;
    install_pairwise_keys_between(&mut scenario, alice, bob);
    let group_key = install_group_on_all(&mut scenario, GroupKey([0x66; 32]));

    let bob_unicast = Cell::new(0usize);
    let unicast_receipt = {
        let mut alice_mac = scenario.macs[alice].borrow_mut();
        alice_mac
            .queue_unicast(
                scenario.identity_ids[alice],
                &scenario.keys[bob],
                b"mixed-unicast",
                &SendOptions::default()
                    .with_ack_requested(true)
                    .with_flood_hops(4),
            )
            .unwrap()
            .unwrap()
    };
    pump_modeled_until(
        &scenario.network,
        &scenario.macs,
        25,
        900,
        |node_index, _, event| {
            if node_index != bob {
                return;
            }
            if let Some(packet) = received_of_type(event, PacketType::Unicast)
                && packet.payload_bytes() == b"mixed-unicast"
            {
                bob_unicast.set(bob_unicast.get() + 1);
            }
        },
        || {
            bob_unicast.get() == 1
                && scenario.macs[alice]
                    .borrow()
                    .identity(scenario.identity_ids[alice])
                    .unwrap()
                    .pending_ack(&unicast_receipt)
                    .is_none()
        },
        "the unicast phase should complete normally",
    );
    settle_modeled(&scenario.network, &scenario.macs);

    let bob_multicast = Cell::new(0usize);
    {
        let mut alice_mac = scenario.macs[alice].borrow_mut();
        alice_mac
            .queue_multicast(
                scenario.identity_ids[alice],
                &group_key,
                b"mixed-multicast",
                &SendOptions::default(),
            )
            .unwrap();
    }
    pump_modeled_until(
        &scenario.network,
        &scenario.macs,
        25,
        700,
        |node_index, _, event| {
            if node_index != bob {
                return;
            }
            if let Some(packet) = received_of_type(event, PacketType::Multicast)
                && packet.payload_bytes() == b"mixed-multicast"
            {
                bob_multicast.set(bob_multicast.get() + 1);
            }
        },
        || bob_multicast.get() == 1,
        "the multicast phase should still work on the same mesh",
    );

    let alice_group_unicast = Cell::new(0usize);
    let group_unicast_receipt = {
        let mut bob_mac = scenario.macs[bob].borrow_mut();
        bob_mac
            .queue_group_unicast(
                scenario.identity_ids[bob],
                &scenario.keys[alice],
                &group_key,
                b"mixed-blind",
                &SendOptions::default()
                    .with_ack_requested(true)
                    .with_flood_hops(4),
            )
            .unwrap()
            .unwrap()
    };
    pump_modeled_until(
        &scenario.network,
        &scenario.macs,
        25,
        900,
        |node_index, _, event| {
            if node_index != alice {
                return;
            }
            if let Some(packet) = received_of_type(event, PacketType::GroupUnicast)
                && packet.payload_bytes() == b"mixed-blind"
            {
                alice_group_unicast.set(alice_group_unicast.get() + 1);
            }
        },
        || {
            alice_group_unicast.get() == 1
                && scenario.macs[bob]
                    .borrow()
                    .identity(scenario.identity_ids[bob])
                    .unwrap()
                    .pending_ack(&group_unicast_receipt)
                    .is_none()
        },
        "the group-unicast phase should also complete on the same mesh",
    );
    settle_modeled(&scenario.network, &scenario.macs);

    let alice_broadcast = Cell::new(0usize);
    let bob_broadcast = Cell::new(0usize);
    {
        let mut midpoint_mac = scenario.macs[1].borrow_mut();
        midpoint_mac
            .queue_broadcast(
                scenario.identity_ids[1],
                b"mixed-broadcast",
                &SendOptions::default().unencrypted().with_flood_hops(4),
            )
            .unwrap();
    }
    pump_modeled_until(
        &scenario.network,
        &scenario.macs,
        25,
        700,
        |node_index, _, event| {
            let Some(packet) = received_of_type(event, PacketType::Broadcast) else {
                return;
            };
            if packet.payload_bytes() != b"mixed-broadcast" {
                return;
            }
            if node_index == alice {
                alice_broadcast.set(alice_broadcast.get() + 1);
            }
            if node_index == bob {
                bob_broadcast.set(bob_broadcast.get() + 1);
            }
        },
        || alice_broadcast.get() == 1 && bob_broadcast.get() == 1,
        "the broadcast phase should still flood across the same mesh",
    );
}

#[test]
fn receive_one_repeater_does_not_forward_reserved_packet_type_five() {
    // Packet type 5 remains opaque and non-routable until the protocol assigns
    // it explicit forwarding semantics.
    let mut repeater = make_mac();
    repeater.repeater_config_mut().mode = RepeaterMode::On;
    let repeater_id = repeater
        .add_identity(DummyIdentity::new([0x10; 32]))
        .unwrap();
    let repeater_hint = repeater
        .identity(repeater_id)
        .unwrap()
        .identity()
        .public_key()
        .repeater_hint();

    let frame = build_reserved5_frame(
        Some((2, 2)),
        Some(&[repeater_hint]),
        Some(&[RepeaterHint([0x33, 0x44])]),
        b"opaque-five",
    );
    repeater.radio_mut().queue_received_frame(frame.as_slice());

    let handled = block_on(repeater.receive_one(|_, _| {})).unwrap();
    assert!(!handled);
    assert!(repeater.tx_queue_mut().pop_next().is_none());
}

#[test]
fn poll_cycle_drains_tx_receives_unicast_and_sends_immediate_ack() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_key = *remote.public_key();
    let peer_id = mac.add_peer(peer_key).unwrap();
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    mac.install_pairwise_keys(local_id, peer_id, keys.clone())
        .unwrap();
    let dst_hint = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();

    mac.tx_queue_mut()
        .enqueue(TxPriority::Application, b"queued", None, None)
        .unwrap();
    mac.radio_mut()
        .queue_received_unicast(&remote, &keys, &dst_hint, b"hello", true);

    let mut seen = None;
    block_on(mac.poll_cycle(|identity, event| {
        if let Some(packet) = received_of_type(&event, PacketType::Unicast) {
            seen = Some((
                identity,
                packet.from_key().unwrap(),
                packet.payload_bytes().to_vec(),
                packet.ack_requested(),
            ));
        }
    }))
    .unwrap();

    assert_eq!(seen, Some((local_id, peer_key, b"hello".to_vec(), true)));
    assert_eq!(mac.radio().transmitted.len(), 2);
    assert_eq!(mac.radio().transmitted[0].as_slice(), b"queued");
    let ack_header = PacketHeader::parse(mac.radio().transmitted[1].as_slice()).unwrap();
    assert_eq!(ack_header.fcf.packet_type(), PacketType::MacAck);
    assert!(mac.tx_queue().is_empty());
}

#[test]
fn poll_cycle_emits_ack_timeout_after_receive_phase() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let peer_key = test_pubkey(0xAB);
    let peer_id = mac.add_peer(peer_key).unwrap();
    mac.install_pairwise_keys(
        local_id,
        peer_id,
        PairwiseKeys {
            k_enc: [1; 32],
            k_mic: [2; 32],
        },
    )
    .unwrap();

    let receipt = mac
        .queue_unicast(
            local_id,
            &peer_key,
            b"hello",
            &SendOptions::default().with_ack_requested(true).no_flood(),
        )
        .unwrap()
        .unwrap();
    mac.tx_queue_mut().pop_next();
    let pending = mac
        .identity_mut(local_id)
        .unwrap()
        .pending_ack_mut(&receipt)
        .unwrap();
    pending.state = AckState::AwaitingAck;
    pending.ack_deadline_ms = 0;

    let mut seen = None;
    block_on(mac.poll_cycle(|identity, event| {
        if let MacEventRef::AckTimeout { peer, receipt } = event {
            seen = Some((identity, peer, receipt));
        }
    }))
    .unwrap();

    assert_eq!(seen, Some((local_id, peer_key, receipt)));
    assert!(
        mac.identity(local_id)
            .unwrap()
            .pending_ack(&receipt)
            .is_none()
    );
}

#[test]
fn confirmed_forwarded_send_no_longer_retries_on_confirmation_timeout() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let peer_key = test_pubkey(0xAB);
    let peer_id = mac.add_peer(peer_key).unwrap();
    mac.install_pairwise_keys(
        local_id,
        peer_id,
        PairwiseKeys {
            k_enc: [1; 32],
            k_mic: [2; 32],
        },
    )
    .unwrap();

    let route = [RepeaterHint([1, 2])];
    let options = SendOptions::default()
        .with_ack_requested(true)
        .try_with_source_route(&route)
        .unwrap();
    let receipt = mac
        .queue_unicast(local_id, &peer_key, b"hello", &options)
        .unwrap()
        .unwrap();
    let _ = block_on(mac.transmit_next(&mut |_, _| {})).unwrap();
    let original_frame = mac
        .identity(local_id)
        .unwrap()
        .pending_ack(&receipt)
        .unwrap()
        .resend
        .frame
        .clone();
    mac.radio_mut()
        .queue_received_frame(original_frame.as_slice());
    let _ = block_on(mac.receive_one(|_, _| {})).unwrap();

    let pending = mac
        .identity_mut(local_id)
        .unwrap()
        .pending_ack_mut(&receipt)
        .unwrap();
    pending.state = AckState::AwaitingAck;
    pending.ack_deadline_ms = 999_999;

    mac.service_pending_ack_timeouts(|_, _| {});

    assert!(mac.tx_queue().is_empty());
}

#[test]
fn forwarded_send_can_confirm_then_complete_on_later_mac_ack() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let peer_key = test_pubkey(0xAB);
    let peer_id = mac.add_peer(peer_key).unwrap();
    mac.install_pairwise_keys(
        local_id,
        peer_id,
        PairwiseKeys {
            k_enc: [1; 32],
            k_mic: [2; 32],
        },
    )
    .unwrap();

    let route = [RepeaterHint([1, 2])];
    let options = SendOptions::default()
        .with_ack_requested(true)
        .try_with_source_route(&route)
        .unwrap();
    let receipt = mac
        .queue_unicast(local_id, &peer_key, b"hello", &options)
        .unwrap()
        .unwrap();
    let _ = block_on(mac.transmit_next(&mut |_, _| {})).unwrap();

    let original_frame = mac
        .identity(local_id)
        .unwrap()
        .pending_ack(&receipt)
        .unwrap()
        .resend
        .frame
        .clone();
    let forwarded_frame = rewrite_forwarded_fixture(original_frame.as_slice());
    mac.radio_mut()
        .queue_received_frame(forwarded_frame.as_slice());
    let handled = block_on(mac.receive_one(|_, _| {})).unwrap();
    assert!(handled);
    assert!(matches!(
        mac.identity(local_id)
            .unwrap()
            .pending_ack(&receipt)
            .unwrap()
            .state,
        AckState::AwaitingAck
    ));

    let ack_tag = mac.ack_trailer_for_test(local_id, &receipt);
    mac.radio_mut().queue_received_mac_ack(ack_tag);

    let mut seen = None;
    let handled = block_on(mac.receive_one(|identity, event| {
        if let MacEventRef::AckReceived { peer, receipt, .. } = event {
            seen = Some((identity, peer, receipt));
        }
    }))
    .unwrap();

    assert!(handled);
    assert_eq!(seen, Some((local_id, peer_key, receipt)));
    assert!(
        mac.identity(local_id)
            .unwrap()
            .pending_ack(&receipt)
            .is_none()
    );
}

#[test]
fn poll_cycle_prefers_mac_ack_over_same_cycle_timeout() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let peer_key = test_pubkey(0xAB);
    let peer_id = mac.add_peer(peer_key).unwrap();
    mac.install_pairwise_keys(
        local_id,
        peer_id,
        PairwiseKeys {
            k_enc: [1; 32],
            k_mic: [2; 32],
        },
    )
    .unwrap();

    let receipt = mac
        .queue_unicast(
            local_id,
            &peer_key,
            b"hello",
            &SendOptions::default().with_ack_requested(true).no_flood(),
        )
        .unwrap()
        .unwrap();
    let ack_tag = mac.ack_trailer_for_test(local_id, &receipt);

    let _ = mac.tx_queue_mut().pop_next();
    let pending = mac
        .identity_mut(local_id)
        .unwrap()
        .pending_ack_mut(&receipt)
        .unwrap();
    pending.state = AckState::AwaitingAck;
    pending.ack_deadline_ms = 0;
    mac.radio_mut().queue_received_mac_ack(ack_tag);

    let mut ack_seen = None;
    let mut timeout_seen = None;
    block_on(mac.poll_cycle(|identity, event| match event {
        MacEventRef::AckReceived { peer, receipt, .. } => {
            ack_seen = Some((identity, peer, receipt))
        }
        MacEventRef::AckTimeout { peer, receipt } => timeout_seen = Some((identity, peer, receipt)),
        _ => {}
    }))
    .unwrap();

    assert_eq!(ack_seen, Some((local_id, peer_key, receipt)));
    assert_eq!(timeout_seen, None);
    assert!(
        mac.identity(local_id)
            .unwrap()
            .pending_ack(&receipt)
            .is_none()
    );
}

#[test]
fn send_receipts_wrap_from_u32_max_back_to_zero() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let peer_key = test_pubkey(0xAB);
    let peer_id = mac.add_peer(peer_key).unwrap();
    mac.install_pairwise_keys(
        local_id,
        peer_id,
        PairwiseKeys {
            k_enc: [1; 32],
            k_mic: [2; 32],
        },
    )
    .unwrap();
    mac.identity_mut(local_id)
        .unwrap()
        .set_next_receipt_for_test(u32::MAX);

    let first = mac
        .queue_unicast(
            local_id,
            &peer_key,
            b"first",
            &SendOptions::default().with_ack_requested(true).no_flood(),
        )
        .unwrap()
        .unwrap();
    let second = mac
        .queue_unicast(
            local_id,
            &peer_key,
            b"second",
            &SendOptions::default().with_ack_requested(true).no_flood(),
        )
        .unwrap()
        .unwrap();

    assert_eq!(first, SendReceipt(u32::MAX));
    assert_eq!(second, SendReceipt(0));
    assert!(
        mac.identity(local_id)
            .unwrap()
            .pending_ack(&first)
            .is_some()
    );
    assert!(
        mac.identity(local_id)
            .unwrap()
            .pending_ack(&second)
            .is_some()
    );
}

#[test]
fn service_pending_ack_timeouts_emits_timeout_and_removes_entry() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let peer_key = test_pubkey(0xAB);
    let peer_id = mac.add_peer(peer_key).unwrap();
    mac.install_pairwise_keys(
        local_id,
        peer_id,
        PairwiseKeys {
            k_enc: [1; 32],
            k_mic: [2; 32],
        },
    )
    .unwrap();

    let receipt = mac
        .queue_unicast(
            local_id,
            &peer_key,
            b"hello",
            &SendOptions::default().with_ack_requested(true).no_flood(),
        )
        .unwrap()
        .unwrap();
    mac.tx_queue_mut().pop_next();
    let pending = mac
        .identity_mut(local_id)
        .unwrap()
        .pending_ack_mut(&receipt)
        .unwrap();
    pending.state = AckState::AwaitingAck;
    pending.ack_deadline_ms = 0;

    let mut seen = None;
    mac.service_pending_ack_timeouts(|identity, event| {
        if let MacEventRef::AckTimeout { peer, receipt } = event {
            seen = Some((identity, peer, receipt));
        }
    });

    assert_eq!(seen, Some((local_id, peer_key, receipt)));
    assert!(
        mac.identity(local_id)
            .unwrap()
            .pending_ack(&receipt)
            .is_none()
    );
}

#[test]
fn service_pending_ack_timeouts_requeues_forwarded_retry() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let peer_key = test_pubkey(0xAB);
    let peer_id = mac.add_peer(peer_key).unwrap();
    mac.install_pairwise_keys(
        local_id,
        peer_id,
        PairwiseKeys {
            k_enc: [1; 32],
            k_mic: [2; 32],
        },
    )
    .unwrap();

    let route = [RepeaterHint([1, 2])];
    let options = SendOptions::default()
        .with_ack_requested(true)
        .try_with_source_route(&route)
        .unwrap();
    let receipt = mac
        .queue_unicast(local_id, &peer_key, b"hello", &options)
        .unwrap()
        .unwrap();
    mac.tx_queue_mut().pop_next();

    let pending = mac
        .identity_mut(local_id)
        .unwrap()
        .pending_ack_mut(&receipt)
        .unwrap();
    pending.ack_deadline_ms = 999_999;
    pending.state = AckState::AwaitingConfirmation {
        confirm_deadline_ms: 0,
    };

    mac.service_pending_ack_timeouts(|_, _| {});

    let retry = mac.tx_queue_mut().pop_next().unwrap();
    assert_eq!(retry.priority, TxPriority::Retry);
    assert_eq!(retry.receipt, Some(receipt));
    assert!(retry.not_before_ms >= mac.clock().now_ms());

    let pending = mac
        .identity(local_id)
        .unwrap()
        .pending_ack(&receipt)
        .unwrap();
    assert_eq!(pending.retries, 1);
    assert!(matches!(pending.state, AckState::RetryQueued));
}

#[test]
fn service_pending_ack_timeouts_reroutes_failed_source_route_once() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let peer_key = test_pubkey(0xAB);
    let peer_id = mac.add_peer(peer_key).unwrap();
    mac.install_pairwise_keys(
        local_id,
        peer_id,
        PairwiseKeys {
            k_enc: [1; 32],
            k_mic: [2; 32],
        },
    )
    .unwrap();

    let mut route = heapless::Vec::new();
    route.push(RepeaterHint([1, 2])).unwrap();
    let mut options = SendOptions::default()
        .with_ack_requested(true)
        .with_flood_hops(5);
    options.source_route = Some(route.clone());

    let receipt = mac
        .queue_unicast(local_id, &peer_key, b"hello", &options)
        .unwrap()
        .unwrap();
    let original = mac.tx_queue_mut().pop_next().unwrap();
    let original_frame = original.frame.clone();

    let pending = mac
        .identity_mut(local_id)
        .unwrap()
        .pending_ack_mut(&receipt)
        .unwrap();
    pending.state = AckState::AwaitingAck;
    pending.ack_deadline_ms = 0;

    let mut timeout_seen = None;
    mac.service_pending_ack_timeouts(|identity, event| {
        if let MacEventRef::AckTimeout { peer, receipt } = event {
            timeout_seen = Some((identity, peer, receipt));
        }
    });

    assert!(timeout_seen.is_none());

    let retry = mac.tx_queue_mut().pop_next().unwrap();
    assert_eq!(retry.priority, TxPriority::Retry);
    assert_eq!(retry.receipt, Some(receipt));

    let retry_header = PacketHeader::parse(retry.frame.as_slice()).unwrap();
    let retry_options =
        ParsedOptions::extract(retry.frame.as_slice(), retry_header.options_range.clone()).unwrap();
    assert!(retry_options.route_retry());
    assert!(retry_options.trace.is_some());
    assert!(retry_options.source_route.is_none());
    assert_eq!(retry_header.flood_hops.unwrap().remaining(), 5);

    let original_header = PacketHeader::parse(original_frame.as_slice()).unwrap();
    assert_eq!(
        &retry.frame.as_slice()[retry_header.mic_range.clone()],
        &original_frame.as_slice()[original_header.mic_range.clone()]
    );

    let pending = mac
        .identity(local_id)
        .unwrap()
        .pending_ack(&receipt)
        .unwrap();
    assert!(matches!(pending.state, AckState::RetryQueued));
    assert_eq!(pending.retries, 0);
    assert!(
        pending.ack_deadline_ms > mac.clock().now_ms(),
        "the rewritten attempt needs a live window while it waits in the queue"
    );
    assert!(pending.resend.source_route.is_none());
    let pending_header = PacketHeader::parse(pending.resend.frame.as_slice()).unwrap();
    let pending_options = ParsedOptions::extract(
        pending.resend.frame.as_slice(),
        pending_header.options_range.clone(),
    )
    .unwrap();
    assert!(pending_options.route_retry());
}

/// Send a flooded, ack-requested unicast and report how long the MAC will wait
/// for the acknowledgment.
fn forwarded_ack_window_for_flood_hops(flood_hops: u8) -> u64 {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let peer_key = test_pubkey(0xAB);
    let peer_id = mac.add_peer(peer_key).unwrap();
    mac.install_pairwise_keys(
        local_id,
        peer_id,
        PairwiseKeys {
            k_enc: [1; 32],
            k_mic: [2; 32],
        },
    )
    .unwrap();

    let receipt = mac
        .queue_unicast(
            local_id,
            &peer_key,
            b"hello",
            &SendOptions::default()
                .with_ack_requested(true)
                .with_flood_hops(flood_hops),
        )
        .unwrap()
        .unwrap();
    let _ = block_on(mac.transmit_next(&mut |_, _| {})).unwrap();

    let sent_ms = mac.clock().now_ms();
    mac.identity(local_id)
        .unwrap()
        .pending_ack(&receipt)
        .unwrap()
        .ack_deadline_ms
        .saturating_sub(sent_ms)
}

/// The retry ladder only measures the first hop, which is the only one this
/// node can watch. The rest of the wait is distance: an acknowledgment from
/// four hops away has eight forwarding delays to cross before it arrives, and
/// charging for them is what stops a delivery that actually worked from being
/// reported as a timeout.
#[test]
fn forwarded_ack_window_grows_with_the_hops_the_ack_must_cross() {
    let near = forwarded_ack_window_for_flood_hops(1);
    let far = forwarded_ack_window_for_flood_hops(4);

    assert!(
        far > near,
        "a four-hop flood ({far} ms) should be given longer than a one-hop one ({near} ms)"
    );
    // T_frame is 100 ms: the ladder is 2.95 + 3 × 3.95 = 14.8 frame times and
    // each further hop of round trip costs 2 × 1.95.
    assert_eq!(near, 1_480 + 2 * 195);
    assert_eq!(far, 1_480 + 8 * 195);
}

/// A route retry waits out a backoff in the transmit queue. The sweep that
/// scheduled it runs again in that window—and must not read the fresh
/// attempt as an expired one, which would report the send failed and pull the
/// retry back out of the queue before it ever aired.
#[test]
fn route_retry_survives_a_timeout_sweep_before_it_airs() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let peer_key = test_pubkey(0xAB);
    let peer_id = mac.add_peer(peer_key).unwrap();
    mac.install_pairwise_keys(
        local_id,
        peer_id,
        PairwiseKeys {
            k_enc: [1; 32],
            k_mic: [2; 32],
        },
    )
    .unwrap();

    let mut route = heapless::Vec::new();
    route.push(RepeaterHint([1, 2])).unwrap();
    let mut options = SendOptions::default()
        .with_ack_requested(true)
        .with_flood_hops(5);
    options.source_route = Some(route);

    let receipt = mac
        .queue_unicast(local_id, &peer_key, b"hello", &options)
        .unwrap()
        .unwrap();
    let _original = mac.tx_queue_mut().pop_next().unwrap();

    let pending = mac
        .identity_mut(local_id)
        .unwrap()
        .pending_ack_mut(&receipt)
        .unwrap();
    pending.state = AckState::AwaitingAck;
    pending.ack_deadline_ms = 0;

    mac.service_pending_ack_timeouts(|_, _| {});
    assert_eq!(mac.tx_queue_mut().len(), 1);
    let now_ms = mac.clock().now_ms();
    assert!(
        !mac.tx_queue_mut().has_ready(now_ms),
        "this test only means something while the retry is still held back"
    );

    // The retry is eligible only later, so the wake-up scheduler must not be
    // pointed at a deadline that has already passed.
    assert!(
        mac.earliest_deadline_ms().unwrap() > mac.clock().now_ms(),
        "an already-expired deadline spins the loop straight back into the sweep"
    );

    let mut timeout_seen = false;
    mac.service_pending_ack_timeouts(|_, event| {
        if matches!(event, MacEventRef::AckTimeout { .. }) {
            timeout_seen = true;
        }
    });

    assert!(!timeout_seen, "the retry had not aired yet");
    assert_eq!(mac.tx_queue_mut().len(), 1, "the retry is still queued");
    assert!(
        mac.identity(local_id)
            .unwrap()
            .pending_ack(&receipt)
            .is_some(),
        "the ack trailer must stay correlatable or the ack cannot be matched"
    );
}

/// The rewritten attempt reuses the original's MIC verbatim, so every byte
/// the AAD covers has to survive replacement of the route and flood budget.
#[test]
fn route_retry_preserves_the_authenticated_header() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let peer_key = test_pubkey(0xAB);
    let peer_id = mac.add_peer(peer_key).unwrap();
    mac.install_pairwise_keys(
        local_id,
        peer_id,
        PairwiseKeys {
            k_enc: [1; 32],
            k_mic: [2; 32],
        },
    )
    .unwrap();

    let mut route = heapless::Vec::new();
    route.push(RepeaterHint([1, 2])).unwrap();
    let mut options = SendOptions::default()
        .with_ack_requested(true)
        .with_flood_hops(5);
    options.source_route = Some(route);

    let receipt = mac
        .queue_unicast(local_id, &peer_key, b"hello", &options)
        .unwrap()
        .unwrap();
    let original = mac.tx_queue_mut().pop_next().unwrap();

    let pending = mac
        .identity_mut(local_id)
        .unwrap()
        .pending_ack_mut(&receipt)
        .unwrap();
    pending.state = AckState::AwaitingAck;
    pending.ack_deadline_ms = 0;
    mac.service_pending_ack_timeouts(|_, _| {});
    let retry = mac.tx_queue_mut().pop_next().unwrap();

    let collect_aad = |frame: &[u8]| {
        let header = PacketHeader::parse(frame).unwrap();
        let mut aad = std::vec::Vec::new();
        feed_aad(&header, frame, None, |chunk| aad.extend_from_slice(chunk)).unwrap();
        aad
    };

    assert_ne!(
        original.frame.as_slice(),
        retry.frame.as_slice(),
        "the route changes while authenticated fields remain identical"
    );
    assert_eq!(
        collect_aad(original.frame.as_slice()),
        collect_aad(retry.frame.as_slice()),
        "the copied MIC only verifies if the AAD is byte-identical"
    );
}

/// A route retry floods to find a replacement route, so it carries a trace
/// even when the send it retries had no reason to—empty, ready for each
/// hop's signal.
#[test]
fn route_retry_adds_a_trace_with_signal() {
    let mut mac = make_mac();
    let (local_id, peer_key, peer_id) = peer_with_source_route(&mut mac);
    let now_ms = mac.clock().now_ms();
    mac.peer_registry_mut().note_arrival(peer_id, false, now_ms);

    let receipt = mac
        .queue_unicast(
            local_id,
            &peer_key,
            b"hello",
            &SendOptions::default().with_ack_requested(true),
        )
        .unwrap()
        .unwrap();
    let original = mac.tx_queue_mut().pop_next().unwrap();
    assert!(!frame_has_trace(original.frame.as_slice()));

    let pending = mac
        .identity_mut(local_id)
        .unwrap()
        .pending_ack_mut(&receipt)
        .unwrap();
    pending.state = AckState::AwaitingAck;
    pending.ack_deadline_ms = 0;
    mac.service_pending_ack_timeouts(|_, _| {});
    let retry = mac.tx_queue_mut().pop_next().unwrap();
    let frame = retry.frame.as_slice();
    let header = PacketHeader::parse(frame).unwrap();
    let options = ParsedOptions::extract(frame, header.options_range).unwrap();
    assert!(options.route_retry());
    assert!(options.source_route.is_none());
    let trace = options.trace(frame).expect("route retry carries a trace");
    assert_eq!(trace.form(), TraceForm::Signal);
    assert!(trace.is_empty());
}

/// A peer cached as directly reachable transmits at
/// `ESTABLISHED_ROUTE_EXTRA_FLOOD_HOPS` no matter how wide a flood the caller asked
/// for, and carries no option saying so. When it stops answering, the cache
/// entry is exactly as stale as a dead source-route hint—the retry has to
/// abandon it and flood at the budget the application actually requested.
///
/// This is the recovery that a zero `ESTABLISHED_ROUTE_EXTRA_FLOOD_HOPS` leans on: no
/// hop is spent on the chance that the peer moved, so the ack timeout is what
/// finds out that it did.
#[test]
fn route_retry_escalates_a_send_narrowed_by_a_cached_direct_route() {
    let (mut mac, local_id, peer_key, peer_id) = mac_with_keyed_peer();
    mac.peer_registry_mut()
        .update_route(peer_id, CachedRoute::Direct);

    let receipt = mac
        .queue_unicast(
            local_id,
            &peer_key,
            b"hello",
            &SendOptions::default()
                .with_ack_requested(true)
                .with_flood_hops(5),
        )
        .unwrap()
        .unwrap();

    let original = mac.tx_queue_mut().pop_next().unwrap();
    let original_header = PacketHeader::parse(original.frame.as_slice()).unwrap();
    let original_options = ParsedOptions::extract(
        original.frame.as_slice(),
        original_header.options_range.clone(),
    )
    .unwrap();
    assert_eq!(
        original_header.flood_hops.map(|hops| hops.remaining()),
        ESTABLISHED_ROUTE_SLACK_FIELD,
        "a direct cache entry should narrow the attempt's budget"
    );
    assert!(
        original_options.source_route.is_none(),
        "the narrowing is recorded in FHOPS, not in an option"
    );

    let pending = mac
        .identity_mut(local_id)
        .unwrap()
        .pending_ack_mut(&receipt)
        .unwrap();
    pending.state = AckState::AwaitingAck;
    pending.ack_deadline_ms = 0;

    let mut timeout_seen = false;
    mac.service_pending_ack_timeouts(|_, event| {
        if matches!(event, MacEventRef::AckTimeout { .. }) {
            timeout_seen = true;
        }
    });
    assert!(!timeout_seen, "the send should be retried, not abandoned");

    let retry = mac.tx_queue_mut().pop_next().unwrap();
    let retry_header = PacketHeader::parse(retry.frame.as_slice()).unwrap();
    let retry_options =
        ParsedOptions::extract(retry.frame.as_slice(), retry_header.options_range.clone()).unwrap();
    assert!(retry_options.route_retry());
    assert!(
        retry_options.trace.is_some(),
        "the retry should ask for a replacement route"
    );
    assert_eq!(retry_header.flood_hops.unwrap().remaining(), 5);
    assert_eq!(
        &retry.frame.as_slice()[retry_header.mic_range.clone()],
        &original.frame.as_slice()[original_header.mic_range.clone()],
        "route retry re-sends the same logical packet"
    );
}

/// A caller that asked for a direct send gets a direct send. Route recovery
/// undoes the MAC's own narrowing; it does not overrule the application.
#[test]
fn route_retry_is_not_attempted_when_the_caller_chose_the_narrow_budget() {
    let (mut mac, local_id, peer_key, peer_id) = mac_with_keyed_peer();
    mac.peer_registry_mut()
        .update_route(peer_id, CachedRoute::Direct);

    let receipt = mac
        .queue_unicast(
            local_id,
            &peer_key,
            b"hello",
            &SendOptions::default().with_ack_requested(true).no_flood(),
        )
        .unwrap()
        .unwrap();

    let original = mac.tx_queue_mut().pop_next().unwrap();
    let original_header = PacketHeader::parse(original.frame.as_slice()).unwrap();
    assert!(
        original_header.flood_hops.is_none(),
        "no_flood should leave the FHOPS byte off entirely"
    );

    let pending = mac
        .identity_mut(local_id)
        .unwrap()
        .pending_ack_mut(&receipt)
        .unwrap();
    pending.state = AckState::AwaitingAck;
    pending.ack_deadline_ms = 0;

    let mut timeout_seen = false;
    mac.service_pending_ack_timeouts(|_, event| {
        if matches!(event, MacEventRef::AckTimeout { .. }) {
            timeout_seen = true;
        }
    });

    assert!(timeout_seen, "a caller-chosen direct send should time out");
    assert!(
        mac.tx_queue_mut().pop_next().is_none(),
        "route retry must not invent a flood the caller declined"
    );
}

/// Nothing was narrowed, so there is no route assumption to abandon.
#[test]
fn route_retry_is_not_attempted_when_the_send_already_flooded_as_asked() {
    let (mut mac, local_id, peer_key, _peer_id) = mac_with_keyed_peer();

    let receipt = mac
        .queue_unicast(
            local_id,
            &peer_key,
            b"hello",
            &SendOptions::default()
                .with_ack_requested(true)
                .with_flood_hops(5),
        )
        .unwrap()
        .unwrap();

    let original = mac.tx_queue_mut().pop_next().unwrap();
    let original_header = PacketHeader::parse(original.frame.as_slice()).unwrap();
    assert_eq!(original_header.flood_hops.unwrap().remaining(), 5);

    let pending = mac
        .identity_mut(local_id)
        .unwrap()
        .pending_ack_mut(&receipt)
        .unwrap();
    pending.state = AckState::AwaitingAck;
    pending.ack_deadline_ms = 0;

    let mut timeout_seen = false;
    mac.service_pending_ack_timeouts(|_, event| {
        if matches!(event, MacEventRef::AckTimeout { .. }) {
            timeout_seen = true;
        }
    });

    assert!(timeout_seen);
    assert!(mac.tx_queue_mut().pop_next().is_none());
}

#[test]
fn route_retry_restores_the_full_budget_after_a_narrowed_source_routed_send() {
    let (mut mac, local_id, peer_key, peer_id) = mac_with_keyed_peer();
    mac.peer_registry_mut().update_route(
        peer_id,
        CachedRoute::Source(
            heapless::Vec::from_slice(&[RepeaterHint([1, 2]), RepeaterHint([3, 4])]).unwrap(),
        ),
    );

    let receipt = mac
        .queue_unicast(
            local_id,
            &peer_key,
            b"hello",
            &SendOptions::default().with_ack_requested(true),
        )
        .unwrap()
        .unwrap();

    let original = mac.tx_queue_mut().pop_next().unwrap();
    let original_header = PacketHeader::parse(original.frame.as_slice()).unwrap();
    assert_eq!(
        original_header.flood_hops.map(|hops| hops.remaining()),
        ESTABLISHED_ROUTE_SLACK_FIELD,
        "the cached route should narrow the attempt's budget"
    );

    let pending = mac
        .identity_mut(local_id)
        .unwrap()
        .pending_ack_mut(&receipt)
        .unwrap();
    pending.state = AckState::AwaitingAck;
    pending.ack_deadline_ms = 0;
    mac.service_pending_ack_timeouts(|_, _| {});

    // The route just failed, so rediscovery must flood as widely as the
    // application originally allowed rather than inherit the narrowed budget.
    let retry = mac.tx_queue_mut().pop_next().unwrap();
    let retry_header = PacketHeader::parse(retry.frame.as_slice()).unwrap();
    let retry_options =
        ParsedOptions::extract(retry.frame.as_slice(), retry_header.options_range.clone()).unwrap();
    assert!(retry_options.route_retry());
    assert_eq!(retry_header.flood_hops.unwrap().remaining(), 5);
}

#[test]
fn queued_retry_does_not_rearm_forward_confirmation_before_retransmit() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let peer_key = test_pubkey(0xAB);
    let peer_id = mac.add_peer(peer_key).unwrap();
    mac.install_pairwise_keys(
        local_id,
        peer_id,
        PairwiseKeys {
            k_enc: [1; 32],
            k_mic: [2; 32],
        },
    )
    .unwrap();

    let route = [RepeaterHint([1, 2])];
    let options = SendOptions::default()
        .with_ack_requested(true)
        .try_with_source_route(&route)
        .unwrap();
    let receipt = mac
        .queue_unicast(local_id, &peer_key, b"hello", &options)
        .unwrap()
        .unwrap();
    mac.tx_queue_mut().pop_next();

    let pending = mac
        .identity_mut(local_id)
        .unwrap()
        .pending_ack_mut(&receipt)
        .unwrap();
    pending.ack_deadline_ms = 999_999;
    pending.state = AckState::AwaitingConfirmation {
        confirm_deadline_ms: 0,
    };

    mac.service_pending_ack_timeouts(|_, _| {});
    mac.service_pending_ack_timeouts(|_, _| {});

    assert_eq!(mac.tx_queue().len(), 1);
    assert!(matches!(
        mac.identity(local_id)
            .unwrap()
            .pending_ack(&receipt)
            .unwrap()
            .state,
        AckState::RetryQueued
    ));
}

#[test]
fn complete_ack_matches_receipt_and_clears_pending_entry() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let peer_key = test_pubkey(0xAB);
    let peer_id = mac.add_peer(peer_key).unwrap();
    mac.install_pairwise_keys(
        local_id,
        peer_id,
        PairwiseKeys {
            k_enc: [1; 32],
            k_mic: [2; 32],
        },
    )
    .unwrap();

    let receipt = mac
        .queue_unicast(
            local_id,
            &peer_key,
            b"hello",
            &SendOptions::default().with_ack_requested(true).no_flood(),
        )
        .unwrap()
        .unwrap();
    let ack_v = mac
        .identity(local_id)
        .unwrap()
        .pending_ack(&receipt)
        .unwrap()
        .ack_v;

    assert_eq!(
        mac.complete_ack(&peer_key, &ack_v),
        Some((local_id, receipt))
    );
    assert!(
        mac.identity(local_id)
            .unwrap()
            .pending_ack(&receipt)
            .is_none()
    );
}

/// Build a sealed pass-through UNAR (someone else's traffic) for repeater
/// tests: full source, arbitrary destination hint, 3 flood hops.
fn build_passing_unar(route_retry: bool) -> heapless::Vec<u8, 256> {
    let remote = DummyIdentity::new([0xAB; 32]);
    let keys = PairwiseKeys {
        k_enc: [3; 32],
        k_mic: [4; 32],
    };
    let mut buf = [0u8; 256];
    let builder = PacketBuilder::new(&mut buf)
        .unicast(NodeHint([0x77, 0x66, 0x55]))
        .source_full(remote.public_key())
        .frame_counter(13)
        .ack_requested()
        .encrypted()
        .mic_size(umsh_core::MicSize::Mic16)
        .flood_hops(3);
    let builder = if route_retry {
        builder.option(OptionNumber::RouteRetry, &[])
    } else {
        builder
    };
    let mut packet = builder.payload(b"ping").build().unwrap();
    CryptoEngine::new(DummyAes, DummySha)
        .seal_packet(&mut packet, &keys)
        .unwrap();
    let mut stored: heapless::Vec<u8, 256> = heapless::Vec::new();
    stored.extend_from_slice(packet.as_bytes()).unwrap();
    stored
}

fn mic_prefix(frame: &[u8]) -> [u8; 4] {
    let header = PacketHeader::parse(frame).unwrap();
    let mic = &frame[header.mic_range.clone()];
    [mic[0], mic[1], mic[2], mic[3]]
}

fn make_repeater_mac() -> TestMac {
    let mut mac = make_mac();
    mac.repeater_config_mut().mode = RepeaterMode::On;
    let _ = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    mac
}

/// Whether an overheard ack has cut `entry`'s channel-access budget.
fn ack_hinted(entry: &crate::QueuedTx<{ crate::MAX_RESEND_FRAME_LEN }>) -> bool {
    entry.cad_attempts == crate::MAX_CAD_ATTEMPTS - crate::ACK_HINTED_CAD_ATTEMPTS
}

/// An ack trailer naming `frame`, with a tag no repeater can check.
fn overheard_trailer(frame: &[u8]) -> [u8; 8] {
    let mut trailer = [0u8; 8];
    trailer[..4].copy_from_slice(&mic_prefix(frame));
    trailer[4..].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
    trailer
}

/// Anyone who heard a packet can send an ack naming its `ack_mic`, and a
/// repeater cannot check the tag. So an overheard ack does not take the
/// forward out of the queue: on a clear channel it airs as it would have.
#[test]
fn a_forged_ack_does_not_remove_a_queued_forward() {
    let mut mac = make_repeater_mac();
    let unar = build_passing_unar(false);

    mac.radio_mut().queue_received_frame(unar.as_slice());
    assert!(block_on(mac.receive_one(|_, _| {})).unwrap());
    assert_eq!(mac.tx_queue().len(), 1);

    mac.radio_mut()
        .queue_received_mac_ack(overheard_trailer(unar.as_slice()));
    let _ = block_on(mac.receive_one(|_, _| {})).unwrap();

    assert_eq!(mac.tx_queue().len(), 1, "the forward stays queued");
    assert!(mac.tx_queue().iter().all(ack_hinted));
    assert_eq!(mac.counters().forward_cancelled, 1);

    mac.clock().advance_ms(60_000);
    block_on(mac.transmit_next(&mut |_, _| {})).unwrap();
    assert_eq!(
        mac.radio().transmitted.len(),
        1,
        "a clear channel carries it"
    );
    assert!(mac.tx_queue().is_empty());
}

/// On a busy channel the hinted forward gives way at once. A forward that
/// never aired stops suppressing its packet, so if the ack was forged the
/// sender's next copy is carried.
#[test]
fn an_ack_hinted_forward_yields_to_a_busy_channel_and_releases_its_packet() {
    let mut mac = make_repeater_mac();
    let unar = build_passing_unar(false);
    mac.radio_mut().queue_received_frame(unar.as_slice());
    assert!(block_on(mac.receive_one(|_, _| {})).unwrap());
    mac.radio_mut()
        .queue_received_mac_ack(overheard_trailer(unar.as_slice()));
    let _ = block_on(mac.receive_one(|_, _| {})).unwrap();

    mac.clock().advance_ms(60_000);
    mac.radio_mut().cad_responses.push_back(true).unwrap();
    block_on(mac.transmit_next(&mut |_, _| {})).unwrap();
    assert_eq!(mac.radio().cad_calls, 1);
    assert!(mac.radio().transmitted.is_empty());
    assert!(mac.tx_queue().is_empty(), "one busy channel ends it");
    assert_eq!(mac.counters().tx_abandoned, 1);

    mac.radio_mut().queue_received_frame(unar.as_slice());
    assert!(block_on(mac.receive_one(|_, _| {})).unwrap());
    assert_eq!(mac.tx_queue().len(), 1, "the next copy is carried");
    assert!(!mac.tx_queue().iter().any(ack_hinted));
}

#[test]
fn overheard_mac_ack_hints_a_route_retry_copy_too() {
    let mut mac = make_repeater_mac();
    let retry_copy = build_passing_unar(true);

    mac.radio_mut().queue_received_frame(retry_copy.as_slice());
    assert!(block_on(mac.receive_one(|_, _| {})).unwrap());
    assert_eq!(mac.tx_queue().len(), 1);

    mac.radio_mut()
        .queue_received_mac_ack(overheard_trailer(retry_copy.as_slice()));
    let _ = block_on(mac.receive_one(|_, _| {})).unwrap();

    assert_eq!(mac.tx_queue().len(), 1);
    assert!(mac.tx_queue().iter().all(ack_hinted));
}

/// A hint acts on the queue, not on the future: a route-retry copy arriving
/// *after* the original was hinted is a fresh forwarding identity—the
/// origin resorted to it because the ack never reached it—and is queued
/// with the full budget, until another overheard ack hints it in turn.
#[test]
fn a_later_route_retry_copy_gets_the_full_budget() {
    let mut mac = make_repeater_mac();
    let original = build_passing_unar(false);
    let retry_copy = build_passing_unar(true);

    mac.radio_mut().queue_received_frame(original.as_slice());
    assert!(block_on(mac.receive_one(|_, _| {})).unwrap());
    let trailer = overheard_trailer(original.as_slice());
    mac.radio_mut().queue_received_mac_ack(trailer);
    let _ = block_on(mac.receive_one(|_, _| {})).unwrap();

    // Same MIC, distinct forwarding identity: queued in full.
    mac.radio_mut().queue_received_frame(retry_copy.as_slice());
    assert!(block_on(mac.receive_one(|_, _| {})).unwrap());
    assert_eq!(mac.tx_queue().len(), 2);
    assert_eq!(
        mac.tx_queue()
            .iter()
            .filter(|entry| ack_hinted(entry))
            .count(),
        1
    );

    mac.radio_mut().queue_received_mac_ack(trailer);
    let _ = block_on(mac.receive_one(|_, _| {})).unwrap();
    assert!(mac.tx_queue().iter().all(ack_hinted));
    assert_eq!(mac.counters().forward_cancelled, 2);
}

#[test]
fn unrelated_mac_ack_leaves_a_queued_forward_alone() {
    let mut mac = make_repeater_mac();
    let unar = build_passing_unar(false);

    mac.radio_mut().queue_received_frame(unar.as_slice());
    assert!(block_on(mac.receive_one(|_, _| {})).unwrap());
    assert_eq!(mac.tx_queue().len(), 1);

    mac.radio_mut()
        .queue_received_mac_ack([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]);
    let _ = block_on(mac.receive_one(|_, _| {})).unwrap();

    assert_eq!(mac.tx_queue().len(), 1);
    assert_eq!(mac.counters().forward_cancelled, 0);
}

/// A MAC ack's own trailer opens with the same four bytes it echoes, so a
/// second copy of the ack must not cancel the queued forward of the ack
/// itself—only the acknowledged data packet's forward is fair game.
#[test]
fn duplicate_mac_ack_does_not_cancel_the_queued_ack_forward() {
    let mut mac = make_repeater_mac();
    let trailer = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let mut buf = [0u8; 256];
    let ack = PacketBuilder::new(&mut buf)
        .mac_ack(trailer)
        .flood_hops(3)
        .build()
        .unwrap();
    let ack: heapless::Vec<u8, 256> = ack.iter().copied().collect();

    mac.radio_mut().queue_received_frame(ack.as_slice());
    assert!(block_on(mac.receive_one(|_, _| {})).unwrap());
    assert_eq!(mac.tx_queue().len(), 1);

    mac.radio_mut().queue_received_frame(ack.as_slice());
    let _ = block_on(mac.receive_one(|_, _| {})).unwrap();

    assert_eq!(mac.tx_queue().len(), 1, "the ack forward survives");
    let queued = mac.tx_queue_mut().pop_next().unwrap();
    let header = PacketHeader::parse(queued.frame.as_slice()).unwrap();
    assert_eq!(header.packet_type(), PacketType::MacAck);
    assert_eq!(mac.counters().forward_cancelled, 0);
}

/// The Ack MIC option is the piggy-backed form of the same evidence: a data
/// packet travelling the other way names the acknowledged packet's MIC
/// prefix, and a forwarder holding that packet reads it without any keys,
/// and with no more reason to trust it.
#[test]
fn ack_mic_option_hints_matching_queued_forward() {
    let mut mac = make_repeater_mac();
    let unar = build_passing_unar(false);

    mac.radio_mut().queue_received_frame(unar.as_slice());
    assert!(block_on(mac.receive_one(|_, _| {})).unwrap());
    assert_eq!(mac.tx_queue().len(), 1);

    // A reply the repeater cannot decrypt, carrying the Ack MIC option.
    let prefix = mic_prefix(unar.as_slice());
    let replier = DummyIdentity::new([0xCD; 32]);
    let reply_keys = PairwiseKeys {
        k_enc: [5; 32],
        k_mic: [6; 32],
    };
    let mut buf = [0u8; 256];
    let mut reply = PacketBuilder::new(&mut buf)
        .unicast(NodeHint([0x44, 0x33, 0x22]))
        .source_full(replier.public_key())
        .frame_counter(2)
        .encrypted()
        .mic_size(umsh_core::MicSize::Mic16)
        .option(OptionNumber::AckMic, &prefix)
        .payload(b"reply")
        .build()
        .unwrap();
    CryptoEngine::new(DummyAes, DummySha)
        .seal_packet(&mut reply, &reply_keys)
        .unwrap();
    mac.radio_mut().queue_received_frame(reply.as_bytes());
    let _ = block_on(mac.receive_one(|_, _| {})).unwrap();

    let unar_forward = mac
        .tx_queue()
        .iter()
        .find(|entry| mic_prefix(entry.frame.as_slice()) == prefix)
        .expect("the forward stays queued");
    assert!(ack_hinted(unar_forward));
    assert_eq!(mac.counters().forward_cancelled, 1);
}

/// The reply that carries an acknowledgment onward also hints the standalone
/// ack it duplicates: a forwarder holding that ack lets it give way to a
/// busy channel rather than contend to deliver what the reply carries.
#[test]
fn ack_mic_option_hints_a_queued_forward_of_the_ack_it_carries() {
    let mut mac = make_repeater_mac();
    let trailer = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let mut buf = [0u8; 256];
    let ack = PacketBuilder::new(&mut buf)
        .mac_ack(trailer)
        .flood_hops(1)
        .build()
        .unwrap();
    let ack: heapless::Vec<u8, 256> = ack.iter().copied().collect();
    mac.radio_mut().queue_received_frame(ack.as_slice());
    assert!(block_on(mac.receive_one(|_, _| {})).unwrap());
    assert_eq!(mac.tx_queue().len(), 1);

    let replier = DummyIdentity::new([0xCD; 32]);
    let reply_keys = PairwiseKeys {
        k_enc: [5; 32],
        k_mic: [6; 32],
    };
    let mut buf = [0u8; 256];
    let mut reply = PacketBuilder::new(&mut buf)
        .unicast(NodeHint([0x44, 0x33, 0x22]))
        .source_full(replier.public_key())
        .frame_counter(2)
        .encrypted()
        .option(OptionNumber::AckMic, &trailer[..4])
        .payload(b"reply")
        .build()
        .unwrap();
    CryptoEngine::new(DummyAes, DummySha)
        .seal_packet(&mut reply, &reply_keys)
        .unwrap();
    mac.radio_mut().queue_received_frame(reply.as_bytes());
    let _ = block_on(mac.receive_one(|_, _| {})).unwrap();

    let ack_forwards: std::vec::Vec<_> = core::iter::from_fn(|| mac.tx_queue_mut().pop_next())
        .filter(|queued| {
            PacketHeader::parse(queued.frame.as_slice())
                .is_ok_and(|header| header.packet_type() == PacketType::MacAck)
        })
        .collect();
    assert_eq!(ack_forwards.len(), 1, "the standalone ack stays queued");
    assert!(ack_hinted(&ack_forwards[0]));
    assert_eq!(mac.counters().forward_cancelled, 1);
}

/// The destination's own half of the same rule. A routed ack retries until
/// it hears a repeater carry it, but once the reply carrying the option
/// goes by the reply carries the acknowledgment, and repeaters let the
/// standalone ack give way—so sending that reply ends the ack's ladder. An
/// ack that has not aired yet still goes out.
#[test]
fn sending_the_ack_mic_ends_the_standalone_acks_retries() {
    for ack_aired in [true, false] {
        let mut mac = make_mac();
        let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
        let remote = DummyIdentity::new([0xAB; 32]);
        let peer_key = *remote.public_key();
        let peer_id = mac.add_peer(peer_key).unwrap();
        let keys = PairwiseKeys {
            k_enc: [1; 32],
            k_mic: [2; 32],
        };
        mac.install_pairwise_keys(local_id, peer_id, keys.clone())
            .unwrap();
        let dst_hint = mac
            .identity(local_id)
            .unwrap()
            .identity()
            .public_key()
            .hint();

        // Heard directly, so the ack goes out with the one-hop backstop
        // and is tracked until a repeater is heard carrying it.
        mac.radio_mut().queue_received_unicast_with_route(
            &remote,
            &keys,
            &dst_hint,
            b"request",
            true,
            7,
            Some((0, 1)),
            None,
            None,
        );
        let mut ack_mic = None;
        block_on(mac.receive_one(|_, event| {
            if let MacEventRef::Received(packet) = event {
                ack_mic = packet.ack_mic();
            }
        }))
        .unwrap();
        let ack_mic = ack_mic.expect("the request asked for an ack");
        let tracked_ack = sole_tracked_receipt(&mac, local_id);
        if ack_aired {
            block_on(mac.drain_tx_queue(&mut |_, _| {})).unwrap();
        }

        mac.queue_unicast(
            local_id,
            &peer_key,
            b"response",
            &SendOptions::default().with_ack_mic(ack_mic),
        )
        .unwrap();

        let still_tracked = mac
            .identity(local_id)
            .unwrap()
            .pending_ack(&tracked_ack)
            .is_some();
        assert_eq!(still_tracked, !ack_aired, "ack aired: {ack_aired}");
    }
}

/// Install identity + peer + pairwise keys; the boilerplate every sender-side
/// tracking test starts from.
fn make_sender_mac() -> (TestMac, LocalIdentityId, PublicKey) {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let peer_key = test_pubkey(0xAB);
    let peer_id = mac.add_peer(peer_key).unwrap();
    mac.install_pairwise_keys(
        local_id,
        peer_id,
        PairwiseKeys {
            k_enc: [1; 32],
            k_mic: [2; 32],
        },
    )
    .unwrap();
    (mac, local_id, peer_key)
}

fn sole_tracked_receipt(mac: &TestMac, local_id: LocalIdentityId) -> SendReceipt {
    let slot = mac.identity(local_id).unwrap();
    let mut entries = slot.pending_acks();
    let (receipt, _) = entries.next().expect("a tracked send");
    assert!(entries.next().is_none(), "exactly one tracked send");
    *receipt
}

/// A non-ACK unicast with a flood budget is tracked internally (no receipt
/// for the caller) and walks the full retry ladder when no repeat is ever
/// heard, ending in silence: no AckTimeout, no retry left behind.
#[test]
fn non_ack_unicast_with_hops_retries_until_the_ladder_ends() {
    let (mut mac, local_id, peer_key) = make_sender_mac();

    let receipt = mac
        .queue_unicast(local_id, &peer_key, b"hello", &SendOptions::default())
        .unwrap();
    assert!(receipt.is_none(), "no receipt for a non-ACK send");
    let receipt = sole_tracked_receipt(&mac, local_id);
    assert!(
        !mac.identity(local_id)
            .unwrap()
            .pending_ack(&receipt)
            .unwrap()
            .expects_ack()
    );

    let mut timeouts = 0u32;
    let mut on_event = |_: LocalIdentityId, event: MacEventRef<'_>| {
        if matches!(event, MacEventRef::AckTimeout { .. }) {
            timeouts += 1;
        }
    };

    let _ = block_on(mac.transmit_next(&mut on_event)).unwrap();
    assert_eq!(mac.radio().transmitted.len(), 1);

    let t_frame = u64::from(mac.radio_mut().t_frame_ms());
    for expected_tx in 2..=(1 + u64::from(crate::MAX_FORWARD_RETRIES)) {
        let confirm_deadline_ms = match mac
            .identity(local_id)
            .unwrap()
            .pending_ack(&receipt)
            .unwrap()
            .state
        {
            AckState::AwaitingConfirmation {
                confirm_deadline_ms,
            } => confirm_deadline_ms,
            other => panic!("expected AwaitingConfirmation, got {other:?}"),
        };
        mac.clock()
            .advance_ms(confirm_deadline_ms.saturating_sub(mac.clock().now_ms()));
        mac.service_pending_ack_timeouts(&mut on_event);
        assert_eq!(mac.tx_queue().len(), 1, "a retry is queued");
        // The retry jitter is flat: at most one frame time.
        mac.clock().advance_ms(t_frame + 1);
        let _ = block_on(mac.transmit_next(&mut on_event)).unwrap();
        assert_eq!(mac.radio().transmitted.len(), expected_tx as usize);
    }

    // Budget spent. The terminal deadline discards the entry in silence.
    let deadline_ms = mac
        .identity(local_id)
        .unwrap()
        .pending_ack(&receipt)
        .unwrap()
        .ack_deadline_ms;
    mac.clock()
        .advance_ms(deadline_ms.saturating_sub(mac.clock().now_ms()));
    mac.service_pending_ack_timeouts(&mut on_event);

    assert!(
        mac.identity(local_id)
            .unwrap()
            .pending_ack(&receipt)
            .is_none()
    );
    assert!(mac.tx_queue().is_empty());
    assert_eq!(timeouts, 0, "a best-effort send times out in silence");
}

/// A direct non-ACK unicast—no flood budget, no source route—is exactly
/// one transmission: nothing tracked, nothing retried.
#[test]
fn non_ack_direct_unicast_is_transmitted_exactly_once() {
    let (mut mac, local_id, peer_key) = make_sender_mac();

    let receipt = mac
        .queue_unicast(
            local_id,
            &peer_key,
            b"hello",
            &SendOptions::default().no_flood(),
        )
        .unwrap();
    assert!(receipt.is_none());
    assert!(
        mac.identity(local_id)
            .unwrap()
            .pending_acks()
            .next()
            .is_none(),
        "a direct non-ACK send is not tracked"
    );

    let _ = block_on(mac.transmit_next(&mut |_, _| {})).unwrap();
    assert_eq!(mac.radio().transmitted.len(), 1);
    assert!(mac.tx_queue().is_empty());

    mac.clock().advance_ms(1_000_000);
    mac.service_pending_ack_timeouts(|_, _| {});
    assert!(mac.tx_queue().is_empty(), "nothing ever retries");
}

/// A tracked non-ACK send must air a frame that solicits the repeat it waits
/// for. A peer cached at the nibble's maximum flood distance pushes the
/// effective budget past what `FHOPS_REM` can encode; without the clamp the
/// builder silently dropped the field, so the frame flew hop-less while the
/// tracking state armed a retry ladder for a repeat no one could ever send.
#[test]
fn an_unencodable_flood_ceiling_still_airs_hops_on_a_tracked_send() {
    let (mut mac, local_id, peer_key, peer_id) = mac_with_keyed_peer();
    mac.peer_registry_mut().update_route(
        peer_id,
        CachedRoute::Flood {
            flood_hops: MAX_FLOOD_HOPS,
            regions: umsh_core::RegionList::new(),
        },
    );

    let receipt = mac
        .queue_unicast(
            local_id,
            &peer_key,
            b"hello",
            &SendOptions::default().with_flood_hops(MAX_FLOOD_HOPS + 1),
        )
        .unwrap();
    assert!(receipt.is_none(), "no receipt for a non-ACK send");

    let tracked = mac
        .identity(local_id)
        .unwrap()
        .pending_acks()
        .next()
        .is_some();
    let queued = mac.tx_queue_mut().pop_next().expect("queued unicast");
    let header = PacketHeader::parse(queued.frame.as_slice()).unwrap();
    let rem = header.flood_hops.map(|hops| hops.remaining());

    assert_eq!(
        rem,
        Some(MAX_FLOOD_HOPS),
        "the budget is clamped, not dropped"
    );
    assert!(tracked, "a flooded non-ACK send is repeat-confirmed");
}

/// The route half of the arming rule: a source-routed send with no flood
/// budget at all still names a repeater that will carry it, so it is tracked.
#[test]
fn non_ack_routed_unicast_without_flood_is_tracked() {
    let (mut mac, local_id, peer_key) = make_sender_mac();
    let route = [RepeaterHint([0x21, 0x43])];

    let receipt = mac
        .queue_unicast(
            local_id,
            &peer_key,
            b"hello",
            // `no_flood` last: `try_with_source_route` back-fills a flood
            // budget when none is set.
            &SendOptions::default()
                .try_with_source_route(&route)
                .unwrap()
                .no_flood(),
        )
        .unwrap();
    assert!(receipt.is_none(), "no receipt for a non-ACK send");

    let queued = mac.tx_queue_mut().pop_next().expect("queued unicast");
    let header = PacketHeader::parse(queued.frame.as_slice()).unwrap();
    assert!(header.flood_hops.is_none(), "no flood budget was attached");

    assert!(
        mac.identity(local_id)
            .unwrap()
            .pending_acks()
            .next()
            .is_some(),
        "the routed hop is expected to repeat, so the send is tracked"
    );
}

/// The overheard repeat that confirms a repeat-only send is a *real* repeater
/// rewrite—FHOPS decremented, a repeater hint prepended to the trace route, a
/// region code inserted, the frame visibly longer—not the pristine frame the
/// sender transmitted. The confirmation key rides on the MIC, which a repeater
/// may not touch, so the rewrite must still match.
#[test]
fn a_real_repeater_rewrite_confirms_the_senders_repeat_only_entry() {
    let (mut sender, local_id, peer_key) = make_sender_mac();
    let _ = sender
        .queue_unicast(
            local_id,
            &peer_key,
            b"hello",
            &SendOptions::default().with_trace(),
        )
        .unwrap();
    let receipt = sole_tracked_receipt(&sender, local_id);
    let _ = block_on(sender.transmit_next(&mut |_, _| {})).unwrap();
    let original = sender.radio().transmitted[0].clone();

    let mut repeater = make_mac();
    repeater.repeater_config_mut().mode = RepeaterMode::On;
    repeater.repeater_config_mut().default_region = Some([0x78, 0x53]);
    let _ = repeater
        .add_identity(DummyIdentity::new([0x30; 32]))
        .unwrap();
    repeater
        .radio_mut()
        .queue_received_frame(original.as_slice());
    let handled = block_on(repeater.receive_one(|_, _| {})).unwrap();
    assert!(handled, "the repeater accepts the flood forward");
    let rewritten = repeater
        .tx_queue_mut()
        .pop_next()
        .expect("a queued forward");
    assert!(
        rewritten.frame.len() > original.len(),
        "the rewrite grew the frame (trace hint + region code)"
    );

    sender
        .radio_mut()
        .queue_received_frame(rewritten.frame.as_slice());
    let mut confirmed = None;
    let handled = block_on(sender.receive_one(|identity, event| {
        if let MacEventRef::Forwarded { receipt, .. } = event {
            confirmed = Some((identity, receipt));
        }
    }))
    .unwrap();

    assert!(handled);
    assert_eq!(confirmed, Some((local_id, receipt)));
    assert!(
        sender
            .identity(local_id)
            .unwrap()
            .pending_ack(&receipt)
            .is_none(),
        "the overheard rewrite completed the send"
    );
}

/// A frame that carries a pending send's MIC over different contents is not
/// that send carried onward: it neither stands the send down nor is
/// reported as a forward. The genuine rewrite still is.
#[test]
fn a_frame_that_only_shares_the_routing_identity_confirms_nothing() {
    let (mut sender, local_id, peer_key) = make_sender_mac();
    let _ = sender
        .queue_unicast(
            local_id,
            &peer_key,
            b"hello",
            &SendOptions::default().with_trace(),
        )
        .unwrap();
    let receipt = sole_tracked_receipt(&sender, local_id);
    let _ = block_on(sender.transmit_next(&mut |_, _| {})).unwrap();
    let original = sender.radio().transmitted[0].clone();
    let (rewritten, _) = forward_through(0x30, original.as_slice());

    let mut forged = rewritten.clone();
    let body = PacketHeader::parse(&forged).unwrap().body_range;
    forged[body.start] ^= 0x01;
    assert_eq!(
        crate::forward_id::forwarding_dup_key(&forged),
        crate::forward_id::forwarding_dup_key(&rewritten),
        "the forgery keys as the send does"
    );

    assert!(heard_forwards(&mut sender, &forged).is_empty());
    assert!(
        sender
            .identity(local_id)
            .unwrap()
            .pending_ack(&receipt)
            .is_some(),
        "the send still waits for a repeat"
    );
    assert_eq!(sender.counters().forward_echo_mismatched, 1);

    assert_eq!(heard_forwards(&mut sender, &rewritten).len(), 1);
    assert!(
        sender
            .identity(local_id)
            .unwrap()
            .pending_ack(&receipt)
            .is_none()
    );
    assert_eq!(sender.counters().forward_echo_mismatched, 1);
}

/// What a forwarder may rewrite—the flood budget, whether one is present at
/// all, the trace and the source route—leaves a frame the same packet;
/// anything else makes it a different one.
#[test]
fn same_packet_ignores_exactly_what_a_forwarder_may_rewrite() {
    let source = DummyIdentity::new([0xAB; 32]);
    let keys = PairwiseKeys {
        k_enc: [3; 32],
        k_mic: [4; 32],
    };
    let dst = NodeHint([0x77, 0x66, 0x55]);
    let route = [RepeaterHint([1, 2]), RepeaterHint([3, 4])];
    let sent = build_received_unicast_frame(
        &source,
        &keys,
        &dst,
        b"ping",
        true,
        None,
        None,
        Some(&route),
    );
    let carried = build_received_unicast_frame(
        &source,
        &keys,
        &dst,
        b"ping",
        true,
        Some((2, 1)),
        Some(&[RepeaterHint([1, 2])]),
        Some(&route[1..]),
    );
    assert!(crate::forward_id::same_packet(&sent, &carried));

    let other = build_received_unicast_frame(
        &source,
        &keys,
        &dst,
        b"pong",
        true,
        None,
        None,
        Some(&route),
    );
    assert!(!crate::forward_id::same_packet(&sent, &other));

    let mut flipped = sent.clone();
    let body = PacketHeader::parse(&flipped).unwrap().body_range;
    flipped[body.start] ^= 0x01;
    assert!(!crate::forward_id::same_packet(&sent, &flipped));
}

/// Forward `frame` through a repeater whose identity is seeded with `seed`,
/// returning the rewrite it queued and the repeater hint it signs it with.
fn forward_through(seed: u8, frame: &[u8]) -> (heapless::Vec<u8, 256>, RepeaterHint) {
    let mut repeater = make_mac();
    repeater.repeater_config_mut().mode = RepeaterMode::On;
    repeater.repeater_config_mut().default_region = Some([0x78, 0x53]);
    let identity = DummyIdentity::new([seed; 32]);
    let hint = identity.public_key().repeater_hint();
    let _ = repeater.add_identity(identity).unwrap();
    repeater.radio_mut().queue_received_frame(frame);
    assert!(block_on(repeater.receive_one(|_, _| {})).unwrap());
    let rewritten = repeater
        .tx_queue_mut()
        .pop_next()
        .expect("a queued forward");
    let mut stored = heapless::Vec::new();
    stored
        .extend_from_slice(rewritten.frame.as_slice())
        .unwrap();
    (stored, hint)
}

/// Every `Forwarded` event `mac` raises on hearing `frame`.
fn heard_forwards(
    mac: &mut TestMac,
    frame: &[u8],
) -> std::vec::Vec<(LocalIdentityId, SendReceipt, Option<RepeaterHint>)> {
    mac.radio_mut().queue_received_frame(frame);
    let mut heard = std::vec::Vec::new();
    let _ = block_on(mac.receive_one(|identity, event| {
        if let MacEventRef::Forwarded {
            receipt, repeater, ..
        } = event
        {
            heard.push((identity, receipt, repeater));
        }
    }))
    .unwrap();
    heard
}

/// Each repeater that carries a send is reported, not only the first, and
/// by the hint it put at the head of the trace route rather than by the
/// frame's source.
#[test]
fn every_overheard_forward_names_its_repeater() {
    let (mut sender, local_id, peer_key) = make_sender_mac();
    let _ = sender
        .queue_unicast(
            local_id,
            &peer_key,
            b"hello",
            &SendOptions::default().with_ack_requested(true).with_trace(),
        )
        .unwrap();
    let receipt = sole_tracked_receipt(&sender, local_id);
    let _ = block_on(sender.transmit_next(&mut |_, _| {})).unwrap();
    let original = sender.radio().transmitted[0].clone();

    let (first, first_hint) = forward_through(0x30, original.as_slice());
    let (second, second_hint) = forward_through(0x40, original.as_slice());
    assert_ne!(first_hint, second_hint);

    assert_eq!(
        heard_forwards(&mut sender, first.as_slice()),
        [(local_id, receipt, Some(first_hint))]
    );
    assert_eq!(
        heard_forwards(&mut sender, second.as_slice()),
        [(local_id, receipt, Some(second_hint))],
        "a second repeater is reported after the send stopped waiting for one"
    );
}

/// A trace hint is anyone's to write, so hearing one proves nothing. A
/// repeater heard forwarding this node's own frame is proven, and no run
/// of receptions naming other repeaters pushes it out of the table.
#[test]
fn a_repeater_that_carried_our_frame_outlasts_a_flood_of_trace_hints() {
    let (mut sender, local_id, peer_key) = make_sender_mac();
    let _ = sender
        .queue_unicast(
            local_id,
            &peer_key,
            b"hello",
            &SendOptions::default().with_ack_requested(true).with_trace(),
        )
        .unwrap();
    let _ = block_on(sender.transmit_next(&mut |_, _| {})).unwrap();
    let original = sender.radio().transmitted[0].clone();

    let (carried, carrier) = forward_through(0x30, original.as_slice());
    assert_eq!(
        heard_forwards(&mut sender, carried.as_slice()).len(),
        1,
        "heard as a forward of this node's own frame"
    );
    assert!(sender.transmitter_observations().is_proven(&carrier));

    // Past the watch, the same frame through other repeaters is just
    // somebody's traffic: it names its repeater and proves nothing.
    sender.clock().advance_ms(crate::ECHO_WATCH_MS);
    for seed in 0..2 * crate::MAX_TRANSMITTER_OBSERVATIONS as u8 {
        let (frame, hint) = forward_through(0x50 + seed, original.as_slice());
        assert!(heard_forwards(&mut sender, frame.as_slice()).is_empty());
        assert!(!sender.transmitter_observations().is_proven(&hint));
    }

    let table = sender.transmitter_observations();
    assert_eq!(table.len(), crate::MAX_TRANSMITTER_OBSERVATIONS);
    assert!(
        table.is_proven(&carrier),
        "the oldest entry, and still held"
    );
    assert_eq!(sender.counters().transmitter_unproven_refused, 0);
}

/// A group message has no acknowledgment to wait for, but its forwards
/// are reported all the same.
#[test]
fn an_overheard_multicast_forward_is_reported() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let group_key = GroupKey([0x5A; 32]);
    mac.add_group(group_key).unwrap();
    let receipt = mac
        .queue_multicast(
            local_id,
            &group_key,
            b"hello",
            &SendOptions::default().with_flood_hops(3),
        )
        .unwrap();
    let _ = block_on(mac.transmit_next(&mut |_, _| {})).unwrap();
    let original = mac.radio().transmitted[0].clone();

    let forwarded = rewrite_forwarded_fixture(original.as_slice());
    assert_eq!(
        heard_forwards(&mut mac, forwarded.as_slice()),
        [(local_id, receipt, None)],
        "a flood without a trace says only that someone forwarded it"
    );
}

/// A forward heard after the watch has lapsed is not reported.
#[test]
fn a_forward_after_the_echo_watch_is_not_reported() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let group_key = GroupKey([0x5A; 32]);
    mac.add_group(group_key).unwrap();
    let _ = mac
        .queue_multicast(
            local_id,
            &group_key,
            b"hello",
            &SendOptions::default().with_flood_hops(3),
        )
        .unwrap();
    let _ = block_on(mac.transmit_next(&mut |_, _| {})).unwrap();
    let original = mac.radio().transmitted[0].clone();

    mac.clock().advance_ms(crate::ECHO_WATCH_MS);
    let forwarded = rewrite_forwarded_fixture(original.as_slice());
    assert!(heard_forwards(&mut mac, forwarded.as_slice()).is_empty());
}

/// Without a trace, a source-routed forward names its repeater by the hint
/// it removed—until a flood hop is spent, after which the route says
/// nothing more.
#[test]
fn a_source_routed_forward_names_the_hint_it_removed() {
    let source = DummyIdentity::new([0x10; 32]);
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    let dst = test_pubkey(0xAB).hint();
    let first = RepeaterHint([0x01, 0x02]);
    let second = RepeaterHint([0x03, 0x04]);
    let route = [first, second];
    let repeater_of = |flood_hops: Option<(u8, u8)>, left: &[RepeaterHint]| {
        let frame = build_received_unicast_frame(
            &source,
            &keys,
            &dst,
            b"hello",
            false,
            flood_hops,
            None,
            Some(left),
        );
        let header = PacketHeader::parse(frame.as_slice()).unwrap();
        let options =
            ParsedOptions::extract(frame.as_slice(), header.options_range.clone()).unwrap();
        crate::echo_watch::forwarding_repeater(&header, &options, frame.as_slice(), &route)
    };

    assert_eq!(repeater_of(None, &[second]), Some(first));
    assert_eq!(repeater_of(None, &[]), Some(second));
    assert_eq!(repeater_of(Some((2, 1)), &[]), None);
    assert_eq!(repeater_of(None, &route), None, "nothing was removed");
}

/// The post-transmit listen window that parks all other traffic belongs to
/// ACK-requested sends only; a best-effort flood send must not stall the
/// node's queue for a confirmation it is merely hoping for.
#[test]
fn repeat_confirmed_send_does_not_block_other_traffic() {
    let (mut mac, local_id, peer_key) = make_sender_mac();

    let _ = mac
        .queue_unicast(local_id, &peer_key, b"hello", &SendOptions::default())
        .unwrap();
    let _ = block_on(mac.transmit_next(&mut |_, _| {})).unwrap();
    assert_eq!(mac.radio().transmitted.len(), 1);

    let _ = mac
        .queue_broadcast(local_id, b"beacon", &SendOptions::default().no_flood())
        .unwrap();
    let _ = block_on(mac.transmit_next(&mut |_, _| {})).unwrap();
    assert_eq!(
        mac.radio().transmitted.len(),
        2,
        "no listen window holds the beacon back"
    );
}

/// Overhearing a repeat completes a repeat-only send outright: `Forwarded`
/// fires and the entry is gone—that repeat was the whole outcome.
#[test]
fn overheard_repeat_completes_a_non_ack_send() {
    let (mut mac, local_id, peer_key) = make_sender_mac();

    let _ = mac
        .queue_unicast(local_id, &peer_key, b"hello", &SendOptions::default())
        .unwrap();
    let receipt = sole_tracked_receipt(&mac, local_id);
    let _ = block_on(mac.transmit_next(&mut |_, _| {})).unwrap();

    let frame = mac
        .identity(local_id)
        .unwrap()
        .pending_ack(&receipt)
        .unwrap()
        .resend
        .frame
        .clone();
    let forwarded = rewrite_forwarded_fixture(frame.as_slice());
    mac.radio_mut().queue_received_frame(forwarded.as_slice());

    let mut confirmed = None;
    let handled = block_on(mac.receive_one(|identity, event| {
        if let MacEventRef::Forwarded { receipt, .. } = event {
            confirmed = Some((identity, receipt));
        }
    }))
    .unwrap();

    assert!(handled);
    assert_eq!(confirmed, Some((local_id, receipt)));
    assert!(
        mac.identity(local_id)
            .unwrap()
            .pending_ack(&receipt)
            .is_none()
    );
}

/// A repeat that arrives while the retransmission sits in backoff still
/// counts: the queued retry is withdrawn and the send completes.
#[test]
fn late_repeat_withdraws_a_queued_retry() {
    let (mut mac, local_id, peer_key) = make_sender_mac();

    let _ = mac
        .queue_unicast(local_id, &peer_key, b"hello", &SendOptions::default())
        .unwrap();
    let receipt = sole_tracked_receipt(&mac, local_id);
    let _ = block_on(mac.transmit_next(&mut |_, _| {})).unwrap();

    let confirm_deadline_ms = match mac
        .identity(local_id)
        .unwrap()
        .pending_ack(&receipt)
        .unwrap()
        .state
    {
        AckState::AwaitingConfirmation {
            confirm_deadline_ms,
        } => confirm_deadline_ms,
        other => panic!("expected AwaitingConfirmation, got {other:?}"),
    };
    mac.clock()
        .advance_ms(confirm_deadline_ms.saturating_sub(mac.clock().now_ms()));
    mac.service_pending_ack_timeouts(|_, _| {});
    assert_eq!(
        mac.tx_queue().len(),
        1,
        "the retry is waiting out its jitter"
    );

    let frame = mac
        .identity(local_id)
        .unwrap()
        .pending_ack(&receipt)
        .unwrap()
        .resend
        .frame
        .clone();
    let forwarded = rewrite_forwarded_fixture(frame.as_slice());
    mac.radio_mut().queue_received_frame(forwarded.as_slice());
    assert!(block_on(mac.receive_one(|_, _| {})).unwrap());

    assert!(
        mac.identity(local_id)
            .unwrap()
            .pending_ack(&receipt)
            .is_none()
    );
    assert!(mac.tx_queue().is_empty(), "the queued retry is withdrawn");
}

/// The same late-repeat handling serves ACK-requested sends: the queued
/// retry is withdrawn and the send moves on to waiting for its ack.
#[test]
fn late_repeat_moves_an_ack_requested_send_to_awaiting_ack() {
    let (mut mac, local_id, peer_key) = make_sender_mac();

    let route = [RepeaterHint([1, 2])];
    let options = SendOptions::default()
        .with_ack_requested(true)
        .try_with_source_route(&route)
        .unwrap();
    let receipt = mac
        .queue_unicast(local_id, &peer_key, b"hello", &options)
        .unwrap()
        .unwrap();
    let _ = block_on(mac.transmit_next(&mut |_, _| {})).unwrap();

    let confirm_deadline_ms = match mac
        .identity(local_id)
        .unwrap()
        .pending_ack(&receipt)
        .unwrap()
        .state
    {
        AckState::AwaitingConfirmation {
            confirm_deadline_ms,
        } => confirm_deadline_ms,
        other => panic!("expected AwaitingConfirmation, got {other:?}"),
    };
    mac.clock()
        .advance_ms(confirm_deadline_ms.saturating_sub(mac.clock().now_ms()));
    mac.service_pending_ack_timeouts(|_, _| {});
    assert_eq!(mac.tx_queue().len(), 1);

    let frame = mac
        .identity(local_id)
        .unwrap()
        .pending_ack(&receipt)
        .unwrap()
        .resend
        .frame
        .clone();
    let forwarded = rewrite_forwarded_fixture(frame.as_slice());
    mac.radio_mut().queue_received_frame(forwarded.as_slice());
    assert!(block_on(mac.receive_one(|_, _| {})).unwrap());

    assert!(matches!(
        mac.identity(local_id)
            .unwrap()
            .pending_ack(&receipt)
            .unwrap()
            .state,
        AckState::AwaitingAck
    ));
    assert!(mac.tx_queue().is_empty(), "the queued retry is withdrawn");
}

/// An ack that lands while a retransmission is queued must take the
/// retransmission with it; the send is over.
#[test]
fn complete_ack_withdraws_a_queued_retry() {
    let (mut mac, local_id, peer_key) = make_sender_mac();

    let route = [RepeaterHint([1, 2])];
    let options = SendOptions::default()
        .with_ack_requested(true)
        .try_with_source_route(&route)
        .unwrap();
    let receipt = mac
        .queue_unicast(local_id, &peer_key, b"hello", &options)
        .unwrap()
        .unwrap();
    let _ = block_on(mac.transmit_next(&mut |_, _| {})).unwrap();

    let confirm_deadline_ms = match mac
        .identity(local_id)
        .unwrap()
        .pending_ack(&receipt)
        .unwrap()
        .state
    {
        AckState::AwaitingConfirmation {
            confirm_deadline_ms,
        } => confirm_deadline_ms,
        other => panic!("expected AwaitingConfirmation, got {other:?}"),
    };
    mac.clock()
        .advance_ms(confirm_deadline_ms.saturating_sub(mac.clock().now_ms()));
    mac.service_pending_ack_timeouts(|_, _| {});
    assert_eq!(mac.tx_queue().len(), 1);

    let ack_v = mac
        .identity(local_id)
        .unwrap()
        .pending_ack(&receipt)
        .unwrap()
        .ack_v;
    assert_eq!(
        mac.complete_ack(&peer_key, &ack_v),
        Some((local_id, receipt))
    );
    assert!(mac.tx_queue().is_empty(), "the queued retry is withdrawn");
}

/// The last line of defense: a queued retransmission whose send no longer
/// has pending state—completed or cancelled through any path—is dropped
/// at the radio's doorstep instead of transmitted.
#[test]
fn transmit_next_drops_a_retry_whose_send_is_finished() {
    let (mut mac, local_id, _peer_key) = make_sender_mac();

    mac.tx_queue_mut()
        .enqueue_with_state(
            TxPriority::Retry,
            b"stale retry",
            Some(SendReceipt(99)),
            Some(local_id),
            0,
            0,
            0,
        )
        .unwrap();

    let result = block_on(mac.transmit_next(&mut |_, _| {})).unwrap();
    assert!(result.is_none());
    assert!(mac.tx_queue().is_empty());
    assert!(mac.radio().transmitted.is_empty(), "nothing went on air");
}

fn received_of_type<'a>(
    event: &'a MacEventRef<'a>,
    packet_type: PacketType,
) -> Option<&'a crate::ReceivedPacketRef<'a>> {
    match event {
        MacEventRef::Received(packet) if packet_matches(packet.packet_type(), packet_type) => {
            Some(packet)
        }
        _ => None,
    }
}

fn is_received_type(event: &MacEventRef<'_>, packet_type: PacketType) -> bool {
    received_of_type(event, packet_type).is_some()
}

fn packet_matches(actual: PacketType, expected: PacketType) -> bool {
    match expected {
        PacketType::Unicast => {
            matches!(actual, PacketType::Unicast | PacketType::UnicastAckReq)
        }
        PacketType::GroupUnicast => {
            matches!(
                actual,
                PacketType::GroupUnicast | PacketType::GroupUnicastAckReq
            )
        }
        _ => actual == expected,
    }
}

fn duplicate_key_for_secure_frame(frame: &[u8]) -> DupCacheKey {
    let header = PacketHeader::parse(frame).unwrap();
    let options = ParsedOptions::extract(frame, header.options_range.clone()).unwrap();
    let mic = &frame[header.mic_range];
    let mut bytes = [0u8; 16];
    bytes[..mic.len()].copy_from_slice(mic);
    DupCacheKey::Mic {
        bytes,
        len: mic.len() as u8,
        route_retry: options.route_retry_count,
    }
}

type TestMac = Mac<DummyPlatform, 4, 16, 8, 16, 16, 256, 64, 4>;

#[test]
fn dfu_reply_receipts_track_unicast_transmission_without_wire_acknowledgments() {
    for group_unicast in [false, true] {
        for abandon in [false, true] {
            let mut mac = make_mac();
            let local = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
            let peer = test_pubkey(0xAB);
            let peer_id = mac.add_peer(peer).unwrap();
            mac.install_pairwise_keys(
                local,
                peer_id,
                PairwiseKeys {
                    k_enc: [1; 32],
                    k_mic: [2; 32],
                },
            )
            .unwrap();
            let key = GroupKey([0x5A; 32]);
            mac.add_group(key).unwrap();
            let options = SendOptions {
                track_transmission: true,
                ..SendOptions::default().no_flood()
            };
            let receipt = if group_unicast {
                mac.queue_group_unicast(local, &peer, &key, b"dfu reply", &options)
            } else {
                mac.queue_unicast(local, &peer, b"dfu reply", &options)
            }
            .unwrap()
            .unwrap();
            assert!(mac.identity(local).unwrap().pending_ack(&receipt).is_none());
            if abandon {
                for _ in 0..crate::MAX_CAD_ATTEMPTS {
                    mac.radio_mut().cad_responses.push_back(true).unwrap();
                }
            }
            let mut transmitted = 0;
            let mut abandoned = 0;
            for _ in 0..crate::MAX_CAD_ATTEMPTS {
                block_on(mac.transmit_next(&mut |_, event| match event {
                    crate::MacEventRef::Transmitted {
                        receipt: actual,
                        wire_bytes,
                        ..
                    } => {
                        assert_eq!(actual, Some(receipt));
                        let header = PacketHeader::parse(wire_bytes).unwrap();
                        assert_eq!(
                            header.fcf.packet_type(),
                            if group_unicast {
                                PacketType::GroupUnicast
                            } else {
                                PacketType::Unicast
                            }
                        );
                        transmitted += 1;
                    }
                    crate::MacEventRef::TxAbandoned {
                        receipt: actual, ..
                    } => {
                        assert_eq!(actual, Some(receipt));
                        abandoned += 1;
                    }
                    _ => {}
                }))
                .unwrap();
                mac.clock().advance_ms(1_000);
            }
            assert_eq!(transmitted, usize::from(!abandon));
            assert_eq!(abandoned, usize::from(abandon));
            assert!(mac.tx_queue().is_empty());
            let receipt = mac
                .queue_unicast(local, &peer, b"cancel", &options)
                .unwrap()
                .unwrap();
            mac.cancel_pending_ack(local, receipt);
            assert!(
                mac.tx_queue().is_empty(),
                "cancel must remove even a non-ACK reply"
            );
        }
    }
}

fn make_mac() -> TestMac {
    Mac::new(
        DummyRadio::default(),
        CryptoEngine::new(DummyAes, DummySha),
        DummyClock {
            now_ms: Cell::new(123),
        },
        DummyRng(7),
        DummyCounterStore::default(),
        RepeaterConfig::default(),
        OperatingPolicy::default(),
    )
}

fn make_small_peer_mac<const PEERS: usize>() -> Mac<DummyPlatform, 4, PEERS, 8, 16, 16, 256, 64> {
    Mac::new(
        DummyRadio::default(),
        CryptoEngine::new(DummyAes, DummySha),
        DummyClock {
            now_ms: Cell::new(123),
        },
        DummyRng(7),
        DummyCounterStore::default(),
        RepeaterConfig::default(),
        OperatingPolicy::default(),
    )
}

fn rewrite_forwarded_fixture(frame: &[u8]) -> heapless::Vec<u8, 256> {
    let mut stored = heapless::Vec::new();
    for byte in frame {
        stored.push(*byte).unwrap();
    }

    let header = PacketHeader::parse(stored.as_slice()).unwrap();
    if let Some(flood_hops) = header.flood_hops {
        stored[1] = flood_hops.decremented().0;
    }

    stored
}

#[allow(
    clippy::too_many_arguments,
    reason = "test fixture: one knob per frame property"
)]
fn build_received_unicast_frame(
    source: &DummyIdentity,
    keys: &PairwiseKeys,
    dst: &umsh_core::NodeHint,
    payload: &[u8],
    ack_requested: bool,
    flood_hops: Option<(u8, u8)>,
    trace: Option<&[RepeaterHint]>,
    source_route: Option<&[RepeaterHint]>,
) -> heapless::Vec<u8, 256> {
    let mut buf = [0u8; 256];
    let builder = PacketBuilder::new(&mut buf)
        .unicast(*dst)
        .source_full(source.public_key())
        .frame_counter(7)
        .encrypted();
    let builder = if ack_requested {
        builder.ack_requested()
    } else {
        builder
    };
    let builder = if let Some((remaining, _)) = flood_hops {
        builder.flood_hops(remaining)
    } else {
        builder
    };
    let builder = if let Some(route) = source_route {
        builder.source_route(route)
    } else {
        builder
    };
    let builder = if let Some(route) = trace {
        let (encoded, used) = encode_trace(route);
        builder.option(OptionNumber::Trace, &encoded[..used])
    } else {
        builder
    };

    let mut packet = builder.payload(payload).build().unwrap();
    if let Some((remaining, accumulated)) = flood_hops {
        packet.header().unwrap();
        packet.as_bytes_mut()[1] = FloodHops::new(remaining, accumulated).unwrap().0;
    }
    CryptoEngine::new(DummyAes, DummySha)
        .seal_packet(&mut packet, keys)
        .unwrap();

    let mut stored = heapless::Vec::new();
    for byte in packet.as_bytes() {
        stored.push(*byte).unwrap();
    }
    stored
}

fn build_received_group_unicast_frame(
    source: &DummyIdentity,
    pairwise: &PairwiseKeys,
    group_keys: &DerivedGroupKeys,
    dst: &umsh_core::NodeHint,
    payload: &[u8],
    ack_requested: bool,
    source_route: Option<&[RepeaterHint]>,
) -> heapless::Vec<u8, 256> {
    let engine = CryptoEngine::new(DummyAes, DummySha);
    let group_unicast_keys = engine.derive_group_unicast_keys(pairwise, group_keys);
    let mut buf = [0u8; 256];
    let builder = PacketBuilder::new(&mut buf)
        .group_unicast(group_keys.group_hint, *dst)
        .source_full(source.public_key())
        .frame_counter(13);
    let builder = if ack_requested {
        builder.ack_requested()
    } else {
        builder
    };
    let builder = if let Some(route) = source_route {
        builder.source_route(route)
    } else {
        builder
    };
    let mut packet = builder.payload(payload).build().unwrap();
    engine
        .seal_group_unicast_packet(&mut packet, &group_unicast_keys, group_keys)
        .unwrap();

    let mut stored = heapless::Vec::new();
    for byte in packet.as_bytes() {
        stored.push(*byte).unwrap();
    }
    stored
}

fn encode_echo_command_payload(command_id: u8, data: &[u8]) -> heapless::Vec<u8, 32> {
    let mut payload = heapless::Vec::new();
    payload.push(PayloadType::MacCommand as u8).unwrap();
    payload.push(command_id).unwrap();
    payload.extend_from_slice(data).unwrap();
    payload
}

fn decrypt_unicast_payload(frame: &[u8], keys: &PairwiseKeys) -> heapless::Vec<u8, 256> {
    let engine = CryptoEngine::new(DummyAes, DummySha);
    let mut buf = [0u8; 256];
    buf[..frame.len()].copy_from_slice(frame);
    let header = PacketHeader::parse(&buf[..frame.len()]).unwrap();
    let body = engine
        .open_packet(&mut buf[..frame.len()], &header, keys, None)
        .unwrap();
    let mut payload = heapless::Vec::new();
    payload.extend_from_slice(&buf[body]).unwrap();
    payload
}

fn decrypt_group_unicast_payload(
    frame: &[u8],
    pairwise: &PairwiseKeys,
    group_keys: &DerivedGroupKeys,
) -> heapless::Vec<u8, 256> {
    let engine = CryptoEngine::new(DummyAes, DummySha);
    let group_unicast_keys = engine.derive_group_unicast_keys(pairwise, group_keys);
    let mut buf = [0u8; 256];
    buf[..frame.len()].copy_from_slice(frame);
    let header = PacketHeader::parse(&buf[..frame.len()]).unwrap();
    let opened = engine
        .decrypt_address_block(&mut buf[..frame.len()], &header, group_keys)
        .unwrap();
    let body = engine
        .open_packet(
            &mut buf[..frame.len()],
            &header,
            &group_unicast_keys,
            Some(&opened.addr),
        )
        .unwrap();
    let mut payload = heapless::Vec::new();
    payload.extend_from_slice(&buf[body]).unwrap();
    payload
}

fn block_on<F: Future>(future: F) -> F::Output {
    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);
    let mut future = pin!(future);
    loop {
        match Future::poll(future.as_mut(), &mut cx) {
            Poll::Ready(output) => return output,
            Poll::Pending => core::hint::spin_loop(),
        }
    }
}

fn noop_waker() -> Waker {
    fn noop_raw_waker() -> RawWaker {
        fn clone(_: *const ()) -> RawWaker {
            noop_raw_waker()
        }
        fn wake(_: *const ()) {}
        fn wake_by_ref(_: *const ()) {}
        fn drop(_: *const ()) {}

        RawWaker::new(
            core::ptr::null(),
            &RawWakerVTable::new(clone, wake, wake_by_ref, drop),
        )
    }

    unsafe { Waker::from_raw(noop_raw_waker()) }
}

fn poll_radio_once<R: Radio<Error = ()>>(
    radio: &mut R,
    buf: &mut [u8],
) -> Poll<Result<RxInfo, ()>> {
    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);
    radio.poll_receive(&mut cx, buf)
}

type DeepModeledMac = crate::test_support::ModeledTestMac<4, 16, 8, 16, 16, 256, 64>;

struct ModeledScenario {
    network: crate::test_support::ModeledNetwork,
    macs: Vec<RefCell<DeepModeledMac>>,
    identity_ids: Vec<LocalIdentityId>,
    keys: Vec<PublicKey>,
    radio_ids: Vec<usize>,
}

fn build_modeled_line_scenario(node_count: usize) -> ModeledScenario {
    let clock = crate::test_support::DummyClock::new(0);
    let network = crate::test_support::ModeledNetwork::with_clock(clock.clone());
    let mut macs = Vec::new();
    let mut identity_ids = Vec::new();
    let mut keys = Vec::new();
    let mut radio_ids = Vec::new();

    for index in 0..node_count {
        let radio = network.add_radio_with_config(256, 50);
        radio_ids.push(radio.id());
        let mut mac = crate::test_support::make_modeled_test_mac(radio, clock.clone());
        mac.repeater_config_mut().mode = (index > 0 && index + 1 < node_count).into();
        let id = mac
            .add_identity(crate::test_support::DummyIdentity::new(
                [0x10u8.wrapping_add(index as u8); 32],
            ))
            .unwrap();
        let key = *mac.identity(id).unwrap().identity().public_key();
        identity_ids.push(id);
        keys.push(key);
        macs.push(RefCell::new(mac));
    }

    for index in 0..node_count.saturating_sub(1) {
        connect_modeled_bidirectional(&network, radio_ids[index], radio_ids[index + 1]);
    }

    ModeledScenario {
        network,
        macs,
        identity_ids,
        keys,
        radio_ids,
    }
}

fn install_endpoint_pairwise_keys(scenario: &mut ModeledScenario) {
    install_pairwise_keys_between(scenario, 0, scenario.keys.len() - 1);
}

fn install_pairwise_keys_between(scenario: &mut ModeledScenario, alice: usize, bob: usize) {
    let pairwise = PairwiseKeys {
        k_enc: [0x21; 32],
        k_mic: [0x42; 32],
    };

    {
        let mut alice_mac = scenario.macs[alice].borrow_mut();
        let peer_id = alice_mac.add_peer(scenario.keys[bob]).unwrap();
        alice_mac
            .install_pairwise_keys(scenario.identity_ids[alice], peer_id, pairwise.clone())
            .unwrap();
    }
    {
        let mut bob_mac = scenario.macs[bob].borrow_mut();
        let peer_id = bob_mac.add_peer(scenario.keys[alice]).unwrap();
        bob_mac
            .install_pairwise_keys(scenario.identity_ids[bob], peer_id, pairwise)
            .unwrap();
    }
}

fn connect_modeled_bidirectional(
    network: &crate::test_support::ModeledNetwork,
    a: usize,
    b: usize,
) {
    let profile = crate::test_support::ModeledLinkProfile {
        connected: true,
        base_rssi: -67,
        base_snr: Snr::from_decibels(9),
        rssi_jitter_dbm: 1,
        snr_jitter_centibels: 5,
        propagation_delay_ms: 3,
        drop_per_thousand: 0,
    };
    network.set_link_profile(a, b, profile);
    network.set_link_profile(b, a, profile);
}

fn connect_modeled_bidirectional_with_profile(
    network: &crate::test_support::ModeledNetwork,
    a: usize,
    b: usize,
    profile: crate::test_support::ModeledLinkProfile,
) {
    network.set_link_profile(a, b, profile);
    network.set_link_profile(b, a, profile);
}

fn disconnect_modeled_bidirectional(
    network: &crate::test_support::ModeledNetwork,
    a: usize,
    b: usize,
) {
    network.disconnect(a, b);
    network.disconnect(b, a);
}

fn pump_modeled_until(
    network: &crate::test_support::ModeledNetwork,
    macs: &[RefCell<DeepModeledMac>],
    step_ms: u64,
    max_steps: usize,
    mut on_event: impl FnMut(usize, LocalIdentityId, &MacEventRef<'_>),
    mut done: impl FnMut() -> bool,
    waiting_for: &str,
) {
    for _ in 0..max_steps {
        if done() {
            return;
        }
        for (node_index, mac_cell) in macs.iter().enumerate() {
            let mut mac = mac_cell.borrow_mut();
            block_on(mac.poll_cycle(|identity, event| {
                on_event(node_index, identity, &event);
            }))
            .unwrap();
        }
        if done() {
            return;
        }
        network.advance_ms(step_ms);
    }
    panic!("timed out waiting for {waiting_for}");
}

/// Pump until nothing is queued or on the air anywhere. A phase can finish
/// with a repeater still waiting to hear a forward carried onward, and a
/// retry it sends then can collide, at a node the next phase's sender
/// cannot hear, with that sender's first frame.
fn settle_modeled(network: &crate::test_support::ModeledNetwork, macs: &[RefCell<DeepModeledMac>]) {
    pump_modeled_until(
        network,
        macs,
        25,
        900,
        |_, _, _| {},
        || {
            !network.has_pending_deliveries()
                && macs.iter().all(|mac| mac.borrow().tx_queue().is_empty())
        },
        "the mesh to fall quiet",
    );
}

fn install_group_on_all(scenario: &mut ModeledScenario, group_key: GroupKey) -> GroupKey {
    for mac in &scenario.macs {
        mac.borrow_mut().add_group(group_key).unwrap();
    }
    group_key
}

fn build_reserved5_frame(
    flood_hops: Option<(u8, u8)>,
    source_route: Option<&[RepeaterHint]>,
    trace: Option<&[RepeaterHint]>,
    body: &[u8],
) -> heapless::Vec<u8, 256> {
    let mut frame = [0u8; 256];
    let mut options_buf = [0u8; 128];
    let mut encoder = umsh_core::options::OptionEncoder::new(&mut options_buf);

    if let Some(route) = source_route {
        let mut encoded = [0u8; 30];
        let mut used = 0usize;
        for hint in route {
            encoded[used..used + 2].copy_from_slice(&hint.0);
            used += 2;
        }
        encoder
            .put(OptionNumber::SourceRoute.as_u16(), &encoded[..used])
            .unwrap();
    }
    if let Some(route) = trace {
        let (encoded, used) = encode_trace(route);
        encoder
            .put(OptionNumber::Trace.as_u16(), &encoded[..used])
            .unwrap();
    }
    let options_len = if source_route.is_some() || trace.is_some() {
        encoder.end_marker().unwrap();
        encoder.finish()
    } else {
        0
    };

    let has_flood_hops = flood_hops.is_some();
    frame[0] = umsh_core::Fcf::new(PacketType::Reserved5, false, has_flood_hops).0;
    let mut cursor = 1usize;
    if let Some((remaining, accumulated)) = flood_hops {
        frame[cursor] = FloodHops::new(remaining, accumulated).unwrap().0;
        cursor += 1;
    }
    if options_len > 0 {
        frame[cursor..cursor + options_len].copy_from_slice(&options_buf[..options_len]);
        cursor += options_len;
    }
    frame[cursor..cursor + body.len()].copy_from_slice(body);
    cursor += body.len();

    let mut stored = heapless::Vec::new();
    stored.extend_from_slice(&frame[..cursor]).unwrap();
    stored
}

struct DummyIdentity {
    public_key: PublicKey,
    #[cfg(feature = "software-crypto")]
    seed: [u8; 32],
}
impl DummyIdentity {
    /// Construct a dummy identity whose public key is a valid Ed25519
    /// point on the curve.
    ///
    /// `seed` is used as the Ed25519 secret-key bytes when the
    /// `software-crypto` feature is active (which it is during workspace
    /// tests via feature unification). This means callers can keep passing
    /// arbitrary 32-byte arrays as test fingerprints and the resulting
    /// public keys will pass `is_valid_ed25519_public_key`. Without the
    /// feature, the raw bytes are used directly (preserving the previous
    /// behavior for builds that don't include the curve validator).
    fn new(seed: [u8; 32]) -> Self {
        #[cfg(feature = "software-crypto")]
        let public_key = {
            use umsh_crypto::software::SoftwareIdentity;
            *SoftwareIdentity::from_secret_bytes(&seed).public_key()
        };
        #[cfg(not(feature = "software-crypto"))]
        let public_key = PublicKey(seed);
        Self {
            public_key,
            #[cfg(feature = "software-crypto")]
            seed,
        }
    }
}

/// Two distinct peer public keys whose 3-byte node hints collide in **both**
/// cfg paths, for exercising ambiguous-hint candidate iteration.
///
/// The seeds share the prefix `AB AB AB`, so without `software-crypto`
/// (where `DummyIdentity` uses the seed bytes verbatim as the public key)
/// the hints collide trivially. With `software-crypto` the seeds derive real
/// Ed25519 points—the pair below was found by a one-off birthday search
/// over seeds of the form `AB AB AB || u64-LE counter || zeros`
/// (counters 1222 and 3291), whose derived public keys share the prefix
/// `FB 24 12`. The assertions re-verify the collision at runtime so a change
/// in key derivation cannot silently turn these tests into non-tests.
fn colliding_hint_peer_keys() -> (PublicKey, PublicKey) {
    let mut seed_a = [0u8; 32];
    seed_a[..3].copy_from_slice(&[0xAB, 0xAB, 0xAB]);
    seed_a[3..11].copy_from_slice(&1222u64.to_le_bytes());
    let mut seed_b = [0u8; 32];
    seed_b[..3].copy_from_slice(&[0xAB, 0xAB, 0xAB]);
    seed_b[3..11].copy_from_slice(&3291u64.to_le_bytes());

    let key_a = *DummyIdentity::new(seed_a).public_key();
    let key_b = *DummyIdentity::new(seed_b).public_key();
    assert_ne!(key_a, key_b, "candidate keys must be distinct");
    assert_eq!(key_a.hint(), key_b.hint(), "candidate hints must collide");
    (key_a, key_b)
}

impl NodeIdentity for DummyIdentity {
    type Error = ();
    fn public_key(&self) -> &PublicKey {
        &self.public_key
    }
    /// A real signature with `software-crypto`, zeros without.
    async fn sign(&self, _message: &[u8]) -> Result<[u8; 64], Self::Error> {
        #[cfg(feature = "software-crypto")]
        return umsh_crypto::software::SoftwareIdentity::from_secret_bytes(&self.seed)
            .sign(_message)
            .await
            .map_err(|_| ());
        #[cfg(not(feature = "software-crypto"))]
        Ok([0u8; 64])
    }
    async fn agree(&self, _peer: &PublicKey) -> Result<SharedSecret, Self::Error> {
        Ok(SharedSecret([0u8; 32]))
    }
}

struct DummyAes;
impl AesProvider for DummyAes {
    type Cipher = MixingCipher;
    fn new_cipher(&self, key: &[u8; 32]) -> Self::Cipher {
        MixingCipher(*key)
    }
}

struct DummySha;
impl Sha256Provider for DummySha {
    fn hash(&self, data: &[&[u8]]) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0] = data
            .iter()
            .map(|chunk| chunk.len() as u8)
            .fold(0, u8::wrapping_add);
        out
    }
    fn hmac(&self, key: &[u8], data: &[&[u8]]) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0] = key.len() as u8;
        out[1] = data
            .iter()
            .map(|chunk| chunk.len() as u8)
            .fold(0, u8::wrapping_add);
        out
    }
}

#[derive(Default)]
struct DummyRadio {
    transmitted: heapless::Vec<heapless::Vec<u8, 256>, 16>,
    /// The power each frame in `transmitted` was sent at.
    transmitted_power: heapless::Vec<Option<i8>, 16>,
    cad_responses: heapless::Deque<bool, 16>,
    cad_calls: u32,
    /// Transmits still to fail with a radio fault before they succeed.
    tx_faults: u8,
    /// Transmits still to be refused by a duty-cycle limit, ahead of
    /// channel-activity detection, before any reaches it.
    duty_refusals: u8,
    /// While set, a transmit never completes: it stays pending until the
    /// caller drops it, the way a driver's `select!` cancels one.
    hold_transmit: bool,
    received: heapless::Deque<heapless::Vec<u8, 256>, 16>,
    /// Signal quality reported for every received frame. Defaults to the
    /// zeroes `RxInfo::default` would give, so tests that do not care read
    /// exactly as they did before this was settable.
    rx_rssi: i16,
    rx_snr: Snr,
    /// Where every received frame is reported as having come from.
    rx_origin: RxOrigin,
    /// Buffered-delivery metadata attached to every received frame.
    rx_buffered: Option<RxBuffered>,
    /// The spreading factor the radio reports, if any.
    spreading_factor: Option<u8>,
    /// The CAD policy each frame in `transmitted` was offered with.
    transmitted_cad: heapless::Vec<umsh_hal::CadPolicy, 16>,
    /// The radio's own clock, which reception end times and
    /// `CadPolicy::SkipUntil` deadlines are read on. It is not the MAC's.
    radio_now_ms: u64,
    /// The end time stamped on every received frame, on that clock.
    rx_end_ms: u64,
    /// Whether the radio gives no end time at all.
    rx_untimed: bool,
    /// Whether the radio's preamble is long enough for an immediate reply
    /// other than a MAC ack.
    long_preamble: bool,
}

impl DummyRadio {
    fn queue_received_broadcast(&mut self, source: &DummyIdentity, payload: &[u8]) {
        let mut buf = [0u8; 256];
        let frame = PacketBuilder::new(&mut buf)
            .broadcast()
            .source_full(source.public_key())
            .payload(payload)
            .build()
            .unwrap();
        self.queue_received_frame(frame);
    }

    fn queue_received_mac_ack(&mut self, ack_trailer: [u8; 8]) {
        let mut buf = [0u8; 256];
        let frame = PacketBuilder::new(&mut buf)
            .mac_ack(ack_trailer)
            .build()
            .unwrap();
        let mut stored = heapless::Vec::new();
        for byte in frame {
            stored.push(*byte).unwrap();
        }
        self.received.push_back(stored).unwrap();
    }

    /// An echo request that arrives asking for both trace options, the way a
    /// ping does.
    /// An echo request as it arrives having crossed one repeater, which
    /// prepended its hint and the signal it heard the frame at. The hop is
    /// what makes the trace worth mirroring: a request that reached us
    /// directly gives the response no repeater to record and no field to
    /// record it in.
    fn queue_received_traced_echo_request(
        &mut self,
        source: &DummyIdentity,
        keys: &PairwiseKeys,
        dst: &umsh_core::NodeHint,
        payload: &[u8],
    ) {
        let mut buf = [0u8; 256];
        let mut packet = PacketBuilder::new(&mut buf)
            .unicast(*dst)
            .source_full(source.public_key())
            .frame_counter(7)
            .encrypted()
            .flood_hops(3)
            .option(OptionNumber::Trace, &[0x11, 0x22, 90, 40])
            .payload(payload)
            .build()
            .unwrap();
        CryptoEngine::new(DummyAes, DummySha)
            .seal_packet(&mut packet, keys)
            .unwrap();
        self.queue_received_frame(packet.as_bytes());
    }

    /// A MAC ack as it arrives after crossing `trace` repeaters, each having
    /// prepended its hint on the way.
    fn queue_received_mac_ack_with_trace(&mut self, ack_trailer: [u8; 8], trace: &[RepeaterHint]) {
        let (encoded, used) = encode_trace(trace);
        let mut buf = [0u8; 256];
        let frame = PacketBuilder::new(&mut buf)
            .mac_ack(ack_trailer)
            .option(OptionNumber::Trace, &encoded[..used])
            .build()
            .unwrap();
        let mut stored = heapless::Vec::new();
        for byte in frame {
            stored.push(*byte).unwrap();
        }
        self.received.push_back(stored).unwrap();
    }

    /// A MAC ack as it arrives after crossing `trace` repeaters, each having
    /// prepended its hint and the SNR, in centibels, it heard the
    /// transmitter before it at.
    fn queue_received_mac_ack_with_signal(
        &mut self,
        ack_trailer: [u8; 8],
        trace: &[RepeaterHint],
        snr_centibels: &[i16],
    ) {
        let (value, len) = encode_signal_trace(trace, &snr_signals(snr_centibels));
        let mut buf = [0u8; 256];
        let frame = PacketBuilder::new(&mut buf)
            .mac_ack(ack_trailer)
            .option(OptionNumber::Trace, &value[..len])
            .build()
            .unwrap();
        self.queue_received_frame(frame);
    }

    /// A flooded unicast as it arrives after crossing `trace` repeaters,
    /// each having prepended its hint and the SNR, in centibels, it heard
    /// the transmitter before it at. Copies of one transmission share a
    /// frame counter.
    fn queue_received_traced_unicast(
        &mut self,
        source: &DummyIdentity,
        keys: &PairwiseKeys,
        dst: &umsh_core::NodeHint,
        frame_counter: u32,
        trace: &[RepeaterHint],
        snr_centibels: &[i16],
    ) {
        let (value, len) = encode_signal_trace(trace, &snr_signals(snr_centibels));
        self.queue_received_traced_unicast_with_value(
            source,
            keys,
            dst,
            frame_counter,
            &value[..len],
        );
    }

    /// As [`Self::queue_received_traced_unicast`], with the Trace option's
    /// value given whole, in whatever form.
    fn queue_received_traced_unicast_with_value(
        &mut self,
        source: &DummyIdentity,
        keys: &PairwiseKeys,
        dst: &umsh_core::NodeHint,
        frame_counter: u32,
        trace: &[u8],
    ) {
        let mut buf = [0u8; 256];
        let mut packet = PacketBuilder::new(&mut buf)
            .unicast(*dst)
            .source_full(source.public_key())
            .frame_counter(frame_counter)
            .encrypted()
            .flood_hops(2)
            .option(OptionNumber::Trace, trace)
            .payload(b"reply")
            .build()
            .unwrap();
        CryptoEngine::new(DummyAes, DummySha)
            .seal_packet(&mut packet, keys)
            .unwrap();
        self.queue_received_frame(packet.as_bytes());
    }

    /// A reply from `source` that piggy-backs an acknowledgment of the
    /// packet whose `ack_mic` this is.
    fn queue_received_reply_acking(
        &mut self,
        source: &DummyIdentity,
        keys: &PairwiseKeys,
        dst: &umsh_core::NodeHint,
        ack_mic: [u8; 4],
    ) {
        let mut buf = [0u8; 256];
        let mut packet = PacketBuilder::new(&mut buf)
            .unicast(*dst)
            .source_full(source.public_key())
            .frame_counter(7)
            .encrypted()
            .option(OptionNumber::AckMic, &ack_mic)
            .payload(b"reply")
            .build()
            .unwrap();
        CryptoEngine::new(DummyAes, DummySha)
            .seal_packet(&mut packet, keys)
            .unwrap();
        self.queue_received_frame(packet.as_bytes());
    }

    fn queue_received_unicast(
        &mut self,
        source: &DummyIdentity,
        keys: &PairwiseKeys,
        dst: &umsh_core::NodeHint,
        payload: &[u8],
        ack_requested: bool,
    ) {
        self.queue_received_unicast_with_route(
            source,
            keys,
            dst,
            payload,
            ack_requested,
            7,
            None,
            None,
            None,
        );
    }

    fn queue_received_unicast_with_source_hint(
        &mut self,
        source: umsh_core::NodeHint,
        keys: &PairwiseKeys,
        dst: &umsh_core::NodeHint,
        payload: &[u8],
        ack_requested: bool,
    ) {
        let mut buf = [0u8; 256];
        let builder = PacketBuilder::new(&mut buf)
            .unicast(*dst)
            .source_hint(source)
            .frame_counter(7)
            .encrypted();
        let builder = if ack_requested {
            builder.ack_requested()
        } else {
            builder
        };
        let mut packet = builder.payload(payload).build().unwrap();
        CryptoEngine::new(DummyAes, DummySha)
            .seal_packet(&mut packet, keys)
            .unwrap();
        self.queue_received_frame(packet.as_bytes());
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "test fixture: one knob per frame property"
    )]
    fn queue_received_unicast_with_route(
        &mut self,
        source: &DummyIdentity,
        keys: &PairwiseKeys,
        dst: &umsh_core::NodeHint,
        payload: &[u8],
        ack_requested: bool,
        frame_counter: u32,
        flood_hops: Option<(u8, u8)>,
        trace: Option<&[RepeaterHint]>,
        source_route: Option<&[RepeaterHint]>,
    ) {
        self.queue_received_unicast_with_thresholds(
            source,
            keys,
            dst,
            payload,
            ack_requested,
            frame_counter,
            flood_hops,
            trace,
            source_route,
            None,
            None,
        );
    }

    /// A unicast from `source`; a `trace` is carried hints-only (see
    /// [`encode_trace`]).
    #[allow(
        clippy::too_many_arguments,
        reason = "test fixture: one knob per frame property"
    )]
    fn queue_received_unicast_with_thresholds(
        &mut self,
        source: &DummyIdentity,
        keys: &PairwiseKeys,
        dst: &umsh_core::NodeHint,
        payload: &[u8],
        ack_requested: bool,
        frame_counter: u32,
        flood_hops: Option<(u8, u8)>,
        trace: Option<&[RepeaterHint]>,
        source_route: Option<&[RepeaterHint]>,
        min_rssi: Option<i16>,
        min_snr: Option<i8>,
    ) {
        let mut buf = [0u8; 256];
        let builder = PacketBuilder::new(&mut buf)
            .unicast(*dst)
            .source_full(source.public_key())
            .frame_counter(frame_counter)
            .encrypted();
        let builder = if ack_requested {
            builder.ack_requested()
        } else {
            builder
        };
        let builder = if let Some((remaining, _accumulated)) = flood_hops {
            builder.flood_hops(remaining)
        } else {
            builder
        };
        let builder = if let Some(route) = source_route {
            builder.source_route(route)
        } else {
            builder
        };
        // `min_rssi`/`min_snr` are the dBm/dB thresholds. Min RSSI is encoded
        // on the wire as an unsigned negated-dBm byte, so a positive dBm
        // threshold is not representable and clamps to 0. Min SNR is a signed
        // 1-byte dB value.
        let builder = if let Some(min_rssi) = min_rssi {
            builder.option(OptionNumber::MinRssi, &[(-min_rssi).clamp(0, 255) as u8])
        } else {
            builder
        };
        let builder = if let Some(route) = trace {
            let (encoded, used) = encode_trace(route);
            builder.option(OptionNumber::Trace, &encoded[..used])
        } else {
            builder
        };
        let builder = if let Some(min_snr) = min_snr {
            builder.option(OptionNumber::MinSnr, &[min_snr as u8])
        } else {
            builder
        };
        let mut packet = builder.payload(payload).build().unwrap();
        if let Some((remaining, accumulated)) = flood_hops {
            packet.header().unwrap();
            packet.as_bytes_mut()[1] = FloodHops::new(remaining, accumulated).unwrap().0;
        }
        CryptoEngine::new(DummyAes, DummySha)
            .seal_packet(&mut packet, keys)
            .unwrap();
        let mut stored = heapless::Vec::new();
        for byte in packet.as_bytes() {
            stored.push(*byte).unwrap();
        }
        self.received.push_back(stored).unwrap();
    }

    /// A unicast from `source` at `frame_counter` carrying an Ack MIC option
    /// naming `ack_mic`.
    #[allow(clippy::too_many_arguments)]
    fn queue_received_unicast_naming(
        &mut self,
        source: &DummyIdentity,
        keys: &PairwiseKeys,
        dst: &umsh_core::NodeHint,
        payload: &[u8],
        ack_requested: bool,
        frame_counter: u32,
        ack_mic: [u8; 4],
    ) {
        let mut buf = [0u8; 256];
        let builder = PacketBuilder::new(&mut buf)
            .unicast(*dst)
            .source_full(source.public_key())
            .frame_counter(frame_counter)
            .encrypted()
            .option(OptionNumber::AckMic, &ack_mic);
        let builder = if ack_requested {
            builder.ack_requested()
        } else {
            builder
        };
        let mut packet = builder.payload(payload).build().unwrap();
        CryptoEngine::new(DummyAes, DummySha)
            .seal_packet(&mut packet, keys)
            .unwrap();
        self.queue_received_frame(packet.as_bytes());
    }

    fn queue_received_unicast_with_counter(
        &mut self,
        source: &DummyIdentity,
        keys: &PairwiseKeys,
        dst: &umsh_core::NodeHint,
        payload: &[u8],
        ack_requested: bool,
        frame_counter: u32,
    ) {
        self.queue_received_unicast_with_route(
            source,
            keys,
            dst,
            payload,
            ack_requested,
            frame_counter,
            None,
            None,
            None,
        );
    }

    fn queue_received_frame(&mut self, frame: &[u8]) {
        let mut stored = heapless::Vec::new();
        for byte in frame {
            stored.push(*byte).unwrap();
        }
        self.received.push_back(stored).unwrap();
    }

    fn queue_received_group_unicast(
        &mut self,
        source: &DummyIdentity,
        pairwise: &PairwiseKeys,
        group_keys: &DerivedGroupKeys,
        dst: &umsh_core::NodeHint,
        payload: &[u8],
        ack_requested: bool,
    ) {
        self.queue_received_group_unicast_with_route(
            source,
            pairwise,
            group_keys,
            dst,
            payload,
            ack_requested,
            None,
        );
    }

    fn queue_received_group_unicast_with_source_hint(
        &mut self,
        source: umsh_core::NodeHint,
        pairwise: &PairwiseKeys,
        group_keys: &DerivedGroupKeys,
        dst: &umsh_core::NodeHint,
        payload: &[u8],
        ack_requested: bool,
    ) {
        let engine = CryptoEngine::new(DummyAes, DummySha);
        let group_unicast_keys = engine.derive_group_unicast_keys(pairwise, group_keys);
        let mut buf = [0u8; 256];
        let builder = PacketBuilder::new(&mut buf)
            .group_unicast(group_keys.group_hint, *dst)
            .source_hint(source)
            .frame_counter(13);
        let builder = if ack_requested {
            builder.ack_requested()
        } else {
            builder
        };
        let mut packet = builder.payload(payload).build().unwrap();
        engine
            .seal_group_unicast_packet(&mut packet, &group_unicast_keys, group_keys)
            .unwrap();
        self.queue_received_frame(packet.as_bytes());
    }

    fn queue_received_unencrypted_group_unicast(
        &mut self,
        source: &DummyIdentity,
        pairwise: &PairwiseKeys,
        group_keys: &DerivedGroupKeys,
        dst: &umsh_core::NodeHint,
        payload: &[u8],
        ack_requested: bool,
    ) {
        let engine = CryptoEngine::new(DummyAes, DummySha);
        let group_unicast_keys = engine.derive_group_unicast_keys(pairwise, group_keys);
        let mut buf = [0u8; 256];
        let builder = PacketBuilder::new(&mut buf)
            .group_unicast(group_keys.group_hint, *dst)
            .source_full(source.public_key())
            .frame_counter(13)
            .unencrypted();
        let builder = if ack_requested {
            builder.ack_requested()
        } else {
            builder
        };
        let mut packet = builder.payload(payload).build().unwrap();
        engine
            .seal_group_unicast_packet(&mut packet, &group_unicast_keys, group_keys)
            .unwrap();
        self.queue_received_frame(packet.as_bytes());
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "test fixture: one knob per frame property"
    )]
    fn queue_received_group_unicast_with_route(
        &mut self,
        source: &DummyIdentity,
        pairwise: &PairwiseKeys,
        group_keys: &DerivedGroupKeys,
        dst: &umsh_core::NodeHint,
        payload: &[u8],
        ack_requested: bool,
        source_route: Option<&[RepeaterHint]>,
    ) {
        self.queue_received_group_unicast_full(
            source,
            pairwise,
            group_keys,
            dst,
            payload,
            ack_requested,
            13,
            source_route,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn queue_received_group_unicast_with_counter(
        &mut self,
        source: &DummyIdentity,
        pairwise: &PairwiseKeys,
        group_keys: &DerivedGroupKeys,
        dst: &umsh_core::NodeHint,
        payload: &[u8],
        ack_requested: bool,
        frame_counter: u32,
    ) {
        self.queue_received_group_unicast_full(
            source,
            pairwise,
            group_keys,
            dst,
            payload,
            ack_requested,
            frame_counter,
            None,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn queue_received_group_unicast_full(
        &mut self,
        source: &DummyIdentity,
        pairwise: &PairwiseKeys,
        group_keys: &DerivedGroupKeys,
        dst: &umsh_core::NodeHint,
        payload: &[u8],
        ack_requested: bool,
        frame_counter: u32,
        source_route: Option<&[RepeaterHint]>,
    ) {
        let engine = CryptoEngine::new(DummyAes, DummySha);
        let group_unicast_keys = engine.derive_group_unicast_keys(pairwise, group_keys);
        let mut buf = [0u8; 256];
        let builder = PacketBuilder::new(&mut buf)
            .group_unicast(group_keys.group_hint, *dst)
            .source_full(source.public_key())
            .frame_counter(frame_counter);
        let builder = if ack_requested {
            builder.ack_requested()
        } else {
            builder
        };
        let builder = if let Some(route) = source_route {
            builder.source_route(route)
        } else {
            builder
        };
        let mut packet = builder.payload(payload).build().unwrap();
        engine
            .seal_group_unicast_packet(&mut packet, &group_unicast_keys, group_keys)
            .unwrap();
        self.queue_received_frame(packet.as_bytes());
    }

    fn queue_received_multicast(
        &mut self,
        source: &DummyIdentity,
        group_hint: GroupHint,
        keys: &PairwiseKeys,
        payload: &[u8],
    ) {
        self.queue_received_multicast_with_flood(source, group_hint, keys, payload, None);
    }

    fn queue_received_multicast_with_flood(
        &mut self,
        source: &DummyIdentity,
        group_hint: GroupHint,
        keys: &PairwiseKeys,
        payload: &[u8],
        flood_hops: Option<(u8, u8)>,
    ) {
        let mut buf = [0u8; 256];
        let builder = PacketBuilder::new(&mut buf)
            .multicast(group_hint)
            .source_full(source.public_key())
            .frame_counter(11)
            .encrypted();
        let builder = if let Some((remaining, _accumulated)) = flood_hops {
            builder.flood_hops(remaining)
        } else {
            builder
        };
        let mut packet = builder.payload(payload).build().unwrap();
        if let Some((remaining, accumulated)) = flood_hops {
            packet.header().unwrap();
            packet.as_bytes_mut()[1] = FloodHops::new(remaining, accumulated).unwrap().0;
        }
        CryptoEngine::new(DummyAes, DummySha)
            .seal_packet(&mut packet, keys)
            .unwrap();
        self.queue_received_frame(packet.as_bytes());
    }
}

impl Radio for DummyRadio {
    type Error = ();
    async fn transmit(
        &mut self,
        data: &[u8],
        options: TxOptions,
    ) -> Result<(), TxError<Self::Error>> {
        if self.hold_transmit {
            core::future::pending::<()>().await;
        }
        if self.duty_refusals != 0 {
            self.duty_refusals -= 1;
            return Err(TxError::DutyLimited);
        }
        if !options.cad.skips_cad_at(self.radio_now_ms) {
            self.cad_calls = self.cad_calls.wrapping_add(1);
            if self.cad_responses.pop_front().unwrap_or(false) {
                return Err(TxError::CadTimeout);
            }
        }
        if self.tx_faults != 0 {
            self.tx_faults -= 1;
            return Err(TxError::Io(()));
        }
        let mut stored = heapless::Vec::new();
        for byte in data {
            stored.push(*byte).unwrap();
        }
        self.transmitted.push(stored).unwrap();
        self.transmitted_power.push(options.power_dbm).unwrap();
        self.transmitted_cad.push(options.cad).unwrap();
        Ok(())
    }
    fn poll_receive(
        &mut self,
        _cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<Result<RxInfo, Self::Error>> {
        let Some(frame) = self.received.pop_front() else {
            return Poll::Pending;
        };
        buf[..frame.len()].copy_from_slice(frame.as_slice());
        Poll::Ready(Ok(RxInfo {
            len: frame.len(),
            rssi: self.rx_rssi,
            snr: self.rx_snr,
            lqi: None,
            origin: self.rx_origin,
            buffered: self.rx_buffered,
            rx_end_ms: (!self.rx_untimed).then_some(self.rx_end_ms),
        }))
    }
    fn max_frame_size(&self) -> usize {
        255
    }
    fn t_frame_ms(&self) -> u32 {
        100
    }
    fn spreading_factor(&self) -> Option<u8> {
        self.spreading_factor
    }
    fn ack_timing(&self) -> umsh_hal::AckTiming {
        umsh_hal::AckTiming {
            long_preamble: self.long_preamble,
            ..umsh_hal::AckTiming::from_t_frame_ms(self.t_frame_ms())
        }
    }
}

struct DummyClock {
    now_ms: Cell<u64>,
}

impl DummyClock {
    fn advance_ms(&self, delta_ms: u64) {
        self.now_ms.set(self.now_ms.get().saturating_add(delta_ms));
    }
}

impl Clock for DummyClock {
    fn now_ms(&self) -> u64 {
        self.now_ms.get()
    }
}

#[derive(Clone, Copy, Default)]
struct DummyDelay;

impl DelayNs for DummyDelay {
    async fn delay_ns(&mut self, _ns: u32) {}
}

struct DummyRng(u8);
impl TryRng for DummyRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut bytes = [0u8; 4];
        self.fill_bytes(&mut bytes);
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut bytes = [0u8; 8];
        self.fill_bytes(&mut bytes);
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        for byte in dest.iter_mut() {
            *byte = self.0;
            self.0 = self.0.wrapping_add(1);
        }
        Ok(())
    }
}

impl TryCryptoRng for DummyRng {}

#[derive(Default)]
struct DummyCounterStore {
    loaded: RefCell<BTreeMap<std::vec::Vec<u8>, u32>>,
    stored: RefCell<std::vec::Vec<(std::vec::Vec<u8>, u32)>>,
    flushes: Cell<u32>,
    /// How many of the next loads fail.
    failing_loads: Cell<u32>,
    /// How many of the next stores fail.
    failing_stores: Cell<u32>,
}

impl DummyCounterStore {
    fn take_failure(budget: &Cell<u32>) -> bool {
        let remaining = budget.get();
        budget.set(remaining.saturating_sub(1));
        remaining > 0
    }
}

impl CounterStore for DummyCounterStore {
    type Error = ();
    async fn load(&self, context: &[u8]) -> Result<u32, Self::Error> {
        if Self::take_failure(&self.failing_loads) {
            return Err(());
        }
        Ok(*self.loaded.borrow().get(context).unwrap_or(&0))
    }
    async fn store(&self, context: &[u8], value: u32) -> Result<(), Self::Error> {
        if Self::take_failure(&self.failing_stores) {
            return Err(());
        }
        self.loaded.borrow_mut().insert(context.to_vec(), value);
        self.stored.borrow_mut().push((context.to_vec(), value));
        Ok(())
    }
    async fn flush(&self) -> Result<(), Self::Error> {
        self.flushes.set(self.flushes.get().wrapping_add(1));
        Ok(())
    }
}

#[derive(Clone, Copy, Default)]
struct DummyKeyValueStore;

impl KeyValueStore for DummyKeyValueStore {
    type Error = ();

    async fn load(&self, _key: &[u8], _buf: &mut [u8]) -> Result<Option<usize>, Self::Error> {
        Ok(None)
    }

    async fn store(&self, _key: &[u8], _value: &[u8]) -> Result<(), Self::Error> {
        Ok(())
    }

    async fn delete(&self, _key: &[u8]) -> Result<(), Self::Error> {
        Ok(())
    }
}

struct DummyPlatform;

impl Platform for DummyPlatform {
    type Identity = DummyIdentity;
    type Aes = DummyAes;
    type Sha = DummySha;
    type Radio = DummyRadio;
    type Delay = DummyDelay;
    type Clock = DummyClock;
    type Rng = DummyRng;
    type CounterStore = DummyCounterStore;
    type KeyValueStore = DummyKeyValueStore;
}
