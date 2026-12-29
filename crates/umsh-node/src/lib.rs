#![allow(async_fn_in_trait)]
#![cfg_attr(not(feature = "std"), no_std)]

//! Application-facing node layer built on top of [`umsh-mac`](umsh_mac).
//!
//! > Note: This reference implementation is a work in progress and was developed
//! > with the assistance of an LLM. It should be considered experimental.
//!
//! `umsh-node` sits between the radio-facing MAC coordinator in `umsh-mac` and the
//! application. Where `umsh-mac` thinks in raw frames, keys, replay windows, and transmit
//! queues, `umsh-node` provides composable abstractions for sending and receiving messages,
//! tracking in-flight sends, and managing group membership.
//!
//! The receive boundary is intentionally low-level: raw subscriptions get a
//! [`ReceivedPacketRef`] that stays close to the accepted on-wire packet. Payload-specific
//! helpers such as those in the `umsh-text` crate live one layer up and are built on top of
//! those raw packet callbacks.
//!
//! This crate requires `alloc` (heap allocation for `String`, `Vec`, etc.). It is
//! otherwise `no_std` compatible.
//!
//! # Architecture overview
//!
//! ```text
//! ┌──────────────────────────────────────────────────────────────┐
//! │  Application                                                 │
//! │  Host · LocalNode · PeerConnection · BoundGroup              │
//! ┌──────────────────────┴───────────────────────────────────────┐
//! │  Host                                                        │
//! │    ├── drives the shared MAC/runtime event loop              │
//! │    └── owns multiple LocalNode handles                       │
//! └──────────────────────┬───────────────────────────────────────┘
//!                        │
//! ┌──────────────────────┴───────────────────────────────────────┐
//! │  LocalNode<M>                                                │
//! │    ├── sends down through MacBackend                         │
//! │    ├── owns per-identity PFS state                           │
//! │    └── dispatches node/peer callback subscriptions           │
//! └──────────────────────┬───────────────────────────────────────┘
//!                        │  MacBackend trait
//! ┌──────────────────────┴───────────────────────────────────────┐
//! │  MacHandle → Mac<P>  (no_std, heapless)                      │
//! └──────────────────────────────────────────────────────────────┘
//! ```
//!
//! # Key types
//!
//! - [`Host`]—preferred multi-identity driver. Owns the shared MAC event loop and routes
//!   inbound traffic to the right [`LocalNode`].
//! - [`LocalNode`]—per-identity application handle. Implements [`Transport`] (unicast /
//!   broadcast), owns PFS state, and exposes raw packet plus control-side subscriptions.
//! - [`BoundGroup`]—a group bound to a `LocalNode`. Implements [`Transport`]
//!   (group unicast / multicast). Available with the `software-crypto` feature.
//! - [`PeerConnection`]—relationship with one remote peer, generic over transport context,
//!   with peer-scoped callback subscriptions.
//! - [`Transport`]—shared send interface (`send` / `send_all`).
//! - [`SendProgressTicket`]—lightweight polling handle for observing in-flight send
//!   progress (`was_transmitted`, `was_acked`, `is_finished`).
//! - [`Subscription`]—owned callback registration that auto-unsubscribes on drop.
//! - [`ReceivedPacketRef`]—borrowed receive view passed into low-level `on_receive(...)`
//!   handlers and wrappers, including local RX observations such as RSSI, SNR, LQI, and
//!   receive timestamp.
//! - [`MacBackend`]—pluggable MAC backend trait for testability.
//!
//! # Control payload types
//!
//! [`umsh_text::OwnedTextMessage`], [`NodeIdentityPayload`], and [`OwnedMacCommand`] are
//! optional heap-allocated conveniences for callers that need
//! to retain parsed payloads across task boundaries. Most receive-side code should prefer the
//! borrowed views from the payload crates and [`ReceivedPacketRef`].
//!
//! # MAC abstraction
//!
//! [`MacBackend`] exposes the public send/configure surface of the MAC coordinator.
//! Safe PFS session management is available with `software-crypto` and builds on
//! that public surface directly.
//!
//! [`MacHandle`](umsh_mac::MacHandle) implements `MacBackend`, and test code can provide
//! a fake implementation to drive the node layer deterministically.
//!
//! # Typical usage
//!
//! For most applications, register callbacks and then let [`Host::run`] own the shared
//! MAC event loop:
//!
//! ```rust,ignore
//! let mut host = Host::new(mac_handle);
//! let node = host.add_node(identity_id);
//! let peer = node.peer(peer_key)?;
//! let chat = umsh_text::UnicastTextChatWrapper::from_peer(&peer);
//!
//! let _messages = chat.on_text(|packet, text| {
//!     println!(
//!         "peer says: {} (hops={})",
//!         text.body,
//!         packet.flood_hops().map(|h| h.remaining()).unwrap_or(0),
//!     );
//! });
//!
//! let _ticket = chat.send_text("hello", &SendOptions::default()).await?;
//! host.run().await?;
//! ```
//!
//! `run()` is the node's data pump, and it is never cancelled. To do other work alongside
//! it, such as reading user input, run the pump as its own task or as a sibling future, and
//! let the other side talk to the node through its handles. The pump already waits on radio
//! activity and protocol deadlines, and a send from the other side wakes it; it needs no
//! poll/sleep loop around it, and no timeout.
//!
//! ```rust,ignore
//! let input = async {
//!     while let Some(line) = stdin.next_line().await? {
//!         chat.send_text(&line, &SendOptions::default()).await?;
//!     }
//!     Ok(())
//! };
//! // The pump is dropped only when the input ends: the node stops with it.
//! tokio::select! {
//!     result = host.run() => result?,
//!     result = input => result?,
//! }
//! ```
//!
//! If you need protocol fidelity instead of a payload wrapper, subscribe directly on the node
//! or peer and inspect the raw packet view:
//!
//! ```rust,ignore
//! let _raw = peer.on_receive(|packet| {
//!     if packet.packet_family() == umsh::mac::PacketFamily::Unicast {
//!         println!(
//!             "from={:?} encrypted={} mic_len={}",
//!             packet.from_key(),
//!             packet.encrypted(),
//!             packet.mic_len(),
//!         );
//!     }
//!     false
//! });
//! ```

#[cfg(not(feature = "alloc"))]
compile_error!("umsh-node currently requires the alloc feature");

extern crate alloc;

mod app_error;
mod app_payload;
mod app_util;
mod dispatch;
#[cfg(feature = "software-crypto")]
mod group;
mod host;
mod identity;
pub mod identity_responder;
pub mod location;
mod mac;
pub mod mac_command;
#[cfg(feature = "software-crypto")]
pub mod meet;
mod node;
mod peer;
pub mod peer_repeaters;
#[cfg(feature = "software-crypto")]
mod pfs;
pub mod ping_path;
mod receive;
mod ticket;
mod transport;

pub use app_error::{AppEncodeError, AppParseError};
pub use app_payload::{
    expect_payload_type, parse_mac_command_payload, parse_node_identity_payload, split_payload_type,
};
#[cfg(feature = "software-crypto")]
pub use group::Group;
pub use host::{Host, HostError, IdentityUpdate, identity_heard_directly, identity_is_trustworthy};
pub use identity::{IdentitySignature, NodeCapabilities, NodeIdentityPayload, NodeRole, forwards};
pub use identity_responder::{
    IdentityRequestContext, NodeIdentityProfile, RespondDecision, default_respond_policy,
    never_respond_policy,
};
pub use mac::{MacBackend, MacBackendError, MacSendError};
pub use mac_command::OwnedMacCommand;
pub use mac_command::{CommandId, MacCommand};
#[cfg(feature = "software-crypto")]
pub use node::BoundGroup;
pub use node::{
    DISCOVERY_COOLDOWN_MS, ForwardLeg, IdentityFilter, LocalNode, NodeError, PfsEndReason,
    PfsFailure, PongMetadata, Subscription,
};
#[cfg(feature = "software-crypto")]
pub use node::{PfsPhase, PfsStatus, PfsView, RetiredPfsView};
pub use peer::{PING_MIC_SIZE, PeerConnection};
pub use peer_repeaters::{
    MAX_PEER_REPEATERS, MergedPeerRepeater, PeerRepeaterRecord, PeerRepeaterTable,
};
#[cfg(feature = "software-crypto")]
pub use pfs::{
    DEFAULT_MAX_PFS_SESSIONS, DEFAULT_PFS_SESSION_MINUTES, PFS_MIC_SIZE, PfsSessionRecord,
};
pub use receive::{
    GroupInfoRef, PacketFamily, ReceivedPacketRef, RepeaterHints, RxAcceptance, RxMetadata,
    SignatureStatus, Snr,
};
pub use ticket::{MAX_TALLIED_REPEATERS, RepeatTally, SendProgressTicket, SendToken};
pub use transport::Transport;

#[cfg(test)]
mod tests {
    #[cfg(feature = "software-crypto")]
    use std::{
        cell::RefCell,
        collections::VecDeque,
        future::Future,
        num::NonZeroU8,
        pin::pin,
        rc::Rc,
        task::{Context, Poll, RawWaker, RawWakerVTable, Waker},
    };
    #[cfg(feature = "software-crypto")]
    use umsh_core::{NodeHint, PublicKey};
    #[cfg(feature = "software-crypto")]
    use umsh_crypto::NodeIdentity;
    #[cfg(feature = "software-crypto")]
    use umsh_crypto::software::SoftwareIdentity;
    #[cfg(feature = "software-crypto")]
    use umsh_hal::Snr;
    #[cfg(feature = "software-crypto")]
    use umsh_mac::MacEventRef;
    #[cfg(feature = "software-crypto")]
    use umsh_mac::{
        CapacityError, LocalIdentityId, PeerHolder, PeerId, SendError, SendOptions, SendReceipt,
    };

    #[cfg(feature = "software-crypto")]
    use crate::ReceivedPacketRef;
    #[cfg(feature = "software-crypto")]
    use crate::{MacBackend, MacBackendError, OwnedMacCommand, PfsSessionRecord, SendToken};
    #[cfg(feature = "software-crypto")]
    use umsh_core::GroupKey;
    #[cfg(feature = "software-crypto")]
    use umsh_text::OwnedTextMessage;
    #[cfg(feature = "software-crypto")]
    #[test]
    fn peer_receive_handlers_precede_node_receive_handlers() {
        use crate::node::{LocalNode, LocalNodeState, NodeMembership};

        let mac = FakeMac::new(Vec::new());
        let dispatcher = Rc::new(RefCell::new(crate::dispatch::EventDispatcher::new()));
        let membership = Rc::new(RefCell::new(NodeMembership::new()));
        let state = Rc::new(RefCell::new(LocalNodeState::new()));
        let node = LocalNode::new(LocalIdentityId(1), mac, dispatcher, membership, state);
        let peer = PublicKey([0x41; 32]);
        let peer_connection = block_on_ready(node.peer(peer)).unwrap();

        let call_order = Rc::new(RefCell::new(Vec::new()));
        let peer_call_order = call_order.clone();
        let _peer_subscription = peer_connection.on_receive(move |_| {
            peer_call_order.borrow_mut().push("peer");
            true
        });
        let node_call_order = call_order.clone();
        let _node_subscription = node.on_receive(move |_| {
            node_call_order.borrow_mut().push("node");
            true
        });

        assert!(node.dispatch_received_packet(&test_unicast_packet(peer, &[0x01, 0x02])));
        assert_eq!(call_order.borrow().as_slice(), ["peer"]);
    }

    #[cfg(feature = "software-crypto")]
    fn test_node(mac: FakeMac) -> crate::node::LocalNode<FakeMac> {
        use crate::node::{LocalNode, LocalNodeState, NodeMembership};

        LocalNode::new(
            LocalIdentityId(1),
            mac,
            Rc::new(RefCell::new(crate::dispatch::EventDispatcher::new())),
            Rc::new(RefCell::new(NodeMembership::new())),
            Rc::new(RefCell::new(LocalNodeState::new())),
        )
    }

    #[cfg(feature = "software-crypto")]
    #[test]
    fn leaving_a_group_unregisters_its_key_from_the_mac() {
        let mac = FakeMac::new(Vec::new());
        let node = test_node(mac.clone());
        let group = crate::Group::private(umsh_core::GroupKey([0x11; 32]), "trail");

        block_on_ready(node.join(&group)).unwrap();
        assert!(mac.holds_group(group.key()));

        block_on_ready(node.leave(&group)).unwrap();
        assert!(!mac.holds_group(group.key()));
        assert!(node.bound_group(&group).is_none());
    }

    #[cfg(feature = "software-crypto")]
    #[test]
    fn rejoining_after_leave_re_registers_the_key_with_the_mac() {
        let mac = FakeMac::new(Vec::new());
        let node = test_node(mac.clone());
        let group = crate::Group::private(umsh_core::GroupKey([0x22; 32]), "camp");

        let first = block_on_ready(node.join(&group)).unwrap();
        block_on_ready(node.leave(&group)).unwrap();
        let second = block_on_ready(node.join(&group)).unwrap();

        // The key is back in the MAC, the fresh handle is live, and the stale
        // one from before the leave is not.
        assert!(mac.holds_group(group.key()));
        assert!(second.is_active());
        assert!(!first.is_active());
    }

    #[cfg(feature = "software-crypto")]
    #[test]
    fn leaving_a_group_that_was_never_joined_is_a_no_op() {
        let mac = FakeMac::new(Vec::new());
        let node = test_node(mac.clone());
        let joined = crate::Group::private(umsh_core::GroupKey([0x33; 32]), "joined");
        let stranger = crate::Group::private(umsh_core::GroupKey([0x44; 32]), "stranger");

        block_on_ready(node.join(&joined)).unwrap();
        block_on_ready(node.leave(&stranger)).unwrap();

        assert!(mac.holds_group(joined.key()));
        assert!(node.bound_group(&joined).is_some());
    }

    #[cfg(feature = "software-crypto")]
    #[test]
    fn receive_callbacks_can_observe_rx_metadata() {
        use crate::node::{LocalNode, LocalNodeState, NodeMembership};

        let mac = FakeMac::new(Vec::new());
        let dispatcher = Rc::new(RefCell::new(crate::dispatch::EventDispatcher::new()));
        let membership = Rc::new(RefCell::new(NodeMembership::new()));
        let state = Rc::new(RefCell::new(LocalNodeState::new()));
        let node = LocalNode::new(LocalIdentityId(1), mac, dispatcher, membership, state);
        let peer = PublicKey([0x44; 32]);

        let observed = Rc::new(RefCell::new(None));
        let observed_for_callback = observed.clone();
        let _subscription = node.on_receive(move |packet| {
            *observed_for_callback.borrow_mut() = Some((
                packet.rssi(),
                packet.snr(),
                packet.lqi(),
                packet.received_at_ms(),
            ));
            true
        });

        let payload = encode_text_payload("metadata");
        let packet = test_unicast_packet_with_rx(
            peer,
            &payload,
            umsh_mac::RxMetadata::new(
                Some(-73),
                Some(Snr::from_centibels(123)),
                NonZeroU8::new(200),
                Some(123_456),
            ),
        );

        assert!(node.dispatch_received_packet(&packet));
        assert_eq!(
            *observed.borrow(),
            Some((
                Some(-73),
                Some(Snr::from_centibels(123)),
                NonZeroU8::new(200),
                Some(123_456),
            ))
        );
    }

    #[cfg(feature = "software-crypto")]
    #[test]
    fn subscription_guard_unregisters_on_drop() {
        use crate::node::{LocalNode, LocalNodeState, NodeMembership};

        let mac = FakeMac::new(Vec::new());
        let dispatcher = Rc::new(RefCell::new(crate::dispatch::EventDispatcher::new()));
        let membership = Rc::new(RefCell::new(NodeMembership::new()));
        let state = Rc::new(RefCell::new(LocalNodeState::new()));
        let node = LocalNode::new(LocalIdentityId(1), mac, dispatcher, membership, state);
        let peer = PublicKey([0x33; 32]);

        let hits = Rc::new(RefCell::new(0u32));
        {
            let hits = hits.clone();
            let _subscription = node.on_receive(move |_| {
                *hits.borrow_mut() += 1;
                true
            });
            assert!(node.dispatch_received_packet(&test_unicast_packet(peer, &[0x01, 0x02])));
        }

        assert_eq!(*hits.borrow(), 1);
        assert!(!node.dispatch_received_packet(&test_unicast_packet(peer, &[0x01, 0x02])));
        assert_eq!(*hits.borrow(), 1);
    }

    #[cfg(feature = "software-crypto")]
    #[test]
    fn a_handler_may_unsubscribe_itself_subscribe_another_and_reach_the_node() {
        let node = test_node(FakeMac::new(Vec::new()));
        let peer = PublicKey([0x55; 32]);
        let calls = Rc::new(RefCell::new(Vec::new()));
        let own = Rc::new(RefCell::new(None::<crate::Subscription>));
        let added = Rc::new(RefCell::new(None::<crate::Subscription>));

        let first = {
            let node = node.clone();
            let calls = calls.clone();
            let own = own.clone();
            let added = added.clone();
            node.clone().on_receive(move |_| {
                calls.borrow_mut().push("first");
                assert!(own.borrow_mut().take().unwrap().unsubscribe());
                let calls = calls.clone();
                *added.borrow_mut() = Some(node.on_receive(move |_| {
                    calls.borrow_mut().push("second");
                    true
                }));
                block_on_ready(node.peer(peer)).unwrap();
                true
            })
        };
        *own.borrow_mut() = Some(first);

        // The handler added during dispatch waits for the next packet.
        assert!(node.dispatch_received_packet(&test_unicast_packet(peer, &[0x01])));
        assert_eq!(calls.borrow().as_slice(), ["first"]);

        assert!(node.dispatch_received_packet(&test_unicast_packet(peer, &[0x02])));
        assert_eq!(calls.borrow().as_slice(), ["first", "second"]);
    }

    #[cfg(feature = "software-crypto")]
    #[test]
    fn a_handler_unsubscribed_by_an_earlier_one_is_not_called() {
        let node = test_node(FakeMac::new(Vec::new()));
        let calls = Rc::new(RefCell::new(Vec::new()));
        let later = Rc::new(RefCell::new(None::<crate::Subscription>));

        let _first = {
            let calls = calls.clone();
            let later = later.clone();
            node.on_beacon(move |_, _| {
                calls.borrow_mut().push("first");
                drop(later.borrow_mut().take());
            })
        };
        *later.borrow_mut() = Some({
            let calls = calls.clone();
            node.on_beacon(move |_, _| calls.borrow_mut().push("later"))
        });

        node.dispatch_beacon(NodeHint([1, 2, 3]), None);
        assert_eq!(calls.borrow().as_slice(), ["first"]);
    }

    #[cfg(feature = "software-crypto")]
    #[test]
    fn callbacks_observe_control_side_events_and_peer_ack_state() {
        use crate::node::{LocalNode, LocalNodeState, NodeMembership};

        let mac = FakeMac::new(Vec::new());
        let dispatcher = Rc::new(RefCell::new(crate::dispatch::EventDispatcher::new()));
        let membership = Rc::new(RefCell::new(NodeMembership::new()));
        let state = Rc::new(RefCell::new(LocalNodeState::new()));
        let node = LocalNode::new(LocalIdentityId(1), mac, dispatcher, membership, state);

        let peer = PublicKey([0x42; 32]);
        let peer_connection = block_on_ready(node.peer(peer)).unwrap();
        let node_discovery = Rc::new(RefCell::new(Vec::new()));
        let beacons = Rc::new(RefCell::new(Vec::new()));
        let commands = Rc::new(RefCell::new(Vec::new()));
        let peer_acks = Rc::new(RefCell::new(Vec::new()));
        let peer_timeouts = Rc::new(RefCell::new(Vec::new()));

        let discovery_log = node_discovery.clone();
        let _discovered_subscription = node.on_node_discovered(move |key, name| {
            discovery_log
                .borrow_mut()
                .push((key, name.map(str::to_string)));
        });
        let beacon_log = beacons.clone();
        let _beacon_subscription = node.on_beacon(move |from_hint, from_key| {
            beacon_log.borrow_mut().push((from_hint, from_key));
        });
        let command_log = commands.clone();
        let _command_subscription = node.on_mac_command(move |from, command| {
            command_log.borrow_mut().push((from, command.clone()));
        });
        let peer_ack_log = peer_acks.clone();
        let _ack_subscription = peer_connection.on_ack_received(move |token| {
            peer_ack_log.borrow_mut().push(token);
        });
        let peer_timeout_log = peer_timeouts.clone();
        let _timeout_subscription = peer_connection.on_ack_timeout(move |token| {
            peer_timeout_log.borrow_mut().push(token);
        });

        let token = SendToken::new(LocalIdentityId(1), SendReceipt(12));
        let timeout_token = SendToken::new(LocalIdentityId(1), SendReceipt(13));
        let hint = NodeHint([1, 2, 3]);
        let command = OwnedMacCommand::EchoRequest {
            data: vec![9, 8, 7],
        };

        node.dispatch_node_discovered(peer, Some("alice"));
        node.dispatch_beacon(hint, Some(peer));
        node.dispatch_mac_command(peer, &command);
        node.dispatch_ack_received(peer, token);
        node.dispatch_ack_timeout(peer, timeout_token);

        assert_eq!(
            node_discovery.borrow().as_slice(),
            &[(peer, Some(String::from("alice")))]
        );
        assert_eq!(beacons.borrow().as_slice(), &[(hint, Some(peer))]);
        assert_eq!(commands.borrow().as_slice(), &[(peer, command)]);
        assert_eq!(peer_acks.borrow().as_slice(), &[token]);
        assert_eq!(peer_timeouts.borrow().as_slice(), &[timeout_token]);
    }

    /// A ping must travel the way the traffic it is measuring would, so the
    /// caller's options carry through untouched. The one exception is the ack
    /// request, which a ping always makes: the acknowledgment is its answer.
    /// It is marked a reachability test with it, so a lost acknowledgment
    /// gets its Route Retry even from a peer never heard. What it sends is a
    /// No-Op, padded as asked.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn ping_honors_caller_options_and_always_requests_an_ack() {
        use crate::node::{LocalNode, LocalNodeState, NodeMembership};
        use umsh_core::MicSize;

        let mac = FakeMac::new(vec![[7u8; 32], [9u8; 32]]);
        let node = LocalNode::new(
            LocalIdentityId(1),
            mac.clone(),
            Rc::new(RefCell::new(crate::dispatch::EventDispatcher::new())),
            Rc::new(RefCell::new(NodeMembership::new())),
            Rc::new(RefCell::new(LocalNodeState::new())),
        );
        let peer_connection = block_on_ready(node.peer(PublicKey([0x55; 32]))).unwrap();

        let options = SendOptions::default()
            .with_mic_size(MicSize::Mic4)
            .with_trace()
            .with_flood_hops(3)
            .with_regions(umsh_core::RegionList::one([0x78, 0x53]));
        block_on_ready(peer_connection.ping(6, &options)).unwrap();

        let sent = mac.take_unicasts().pop().expect("ping send");
        assert_eq!(sent.options.mic_size, MicSize::Mic4);
        assert!(sent.options.trace);
        assert_eq!(sent.options.flood_hops, Some(3));
        assert_eq!(sent.options.regions.as_slice(), [[0x78, 0x53]]);
        assert!(sent.options.ack_requested, "the ack is the answer");
        assert!(sent.options.reachability_test);
        let mut no_op = vec![umsh_core::PayloadType::MacCommand as u8, 9];
        no_op.extend([0xA5; 6]);
        assert_eq!(sent.payload, no_op);
        assert_eq!(
            parse_owned_mac_command(&sent.payload),
            OwnedMacCommand::Noop
        );

        // `no_flood` is a distinct state from an unset budget and must also
        // survive, rather than collapsing back to the wide default.
        block_on_ready(peer_connection.ping(0, &SendOptions::default().no_flood())).unwrap();
        let sent = mac.take_unicasts().pop().expect("ping send");
        assert_eq!(sent.options.flood_hops, None);
    }

    /// A ping the MAC refused to send is not waited for: its caller has the
    /// error, and it never times out.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn unsent_ping_never_times_out() {
        let mac = FakeMac::new(vec![[7u8; 32]]);
        let node = test_node(mac.clone());
        let peer = PublicKey([0x55; 32]);
        let peer_connection = block_on_ready(node.peer(peer)).unwrap();
        let timeouts = Rc::new(RefCell::new(0u32));
        let counted = timeouts.clone();
        let _subscription = node.on_ping_timeout(move |_| *counted.borrow_mut() += 1);

        mac.state.borrow_mut().refuse_sends = true;
        assert!(block_on_ready(peer_connection.ping(0, &SendOptions::default())).is_err());

        assert_eq!(*timeouts.borrow(), 0);
        assert_eq!(node.take_ping(peer), None, "nothing is left waiting");
    }

    /// The MIC size pings are normally sent with. A ping frame is otherwise
    /// nearly half authenticator.
    #[test]
    fn ping_mic_size_is_eight_bytes() {
        assert_eq!(crate::PING_MIC_SIZE, umsh_core::MicSize::Mic8);
        assert_eq!(crate::PING_MIC_SIZE.byte_len(), 8);
    }

    /// How much padding fits is a property of the frame the ping is sealed
    /// into—MIC size, source form, options—and the MAC builder is the only
    /// thing that knows all of it. A ping asks for the size it was told to and
    /// lets an oversize request fail at the builder, rather than being quietly
    /// shortened to a length that measures a different frame than the caller
    /// asked about.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn ping_padding_is_not_capped_by_the_node_layer() {
        let mac = FakeMac::new(vec![[7u8; 32]]);
        let node = test_node(mac.clone());
        let peer_connection = block_on_ready(node.peer(PublicKey([0x55; 32]))).unwrap();

        block_on_ready(peer_connection.ping(120, &SendOptions::default())).unwrap();

        let sent = mac.take_unicasts().pop().expect("ping send");
        assert_eq!(sent.payload.len(), 2 + 120, "the command plus the fill");
    }

    /// How an acknowledgment arrived, for a ping it answers: heard at
    /// `received_at_ms`, at -90 dBm.
    #[cfg(feature = "software-crypto")]
    fn heard_at(received_at_ms: u64) -> umsh_mac::RxMetadata {
        umsh_mac::RxMetadata::new(
            Some(-90),
            Some(umsh_mac::Snr::from_centibels(40)),
            None,
            Some(received_at_ms),
        )
    }

    /// How a directly heard acknowledgment of a first send came back.
    #[cfg(feature = "software-crypto")]
    fn direct_answer() -> crate::node::PingAnswer<'static> {
        crate::node::PingAnswer {
            hop_count: Some(1),
            ..Default::default()
        }
    }

    /// The acknowledgment of the send `receipt` names, heard directly at
    /// `received_at_ms`.
    #[cfg(feature = "software-crypto")]
    fn ack_of(peer: PublicKey, receipt: u32, received_at_ms: u64) -> MacEventRef<'static> {
        MacEventRef::AckReceived {
            peer,
            receipt: SendReceipt(receipt),
            route_retry: 0,
            flooded: false,
            rx: heard_at(received_at_ms),
            hop_count: Some(1),
            trace: None,
            report: None,
        }
    }

    /// A peer reached through a group pings over that group. The ping is
    /// measuring the path the group's traffic takes, so it has to be carried
    /// the same way—and its acknowledgment answers it just as a unicast
    /// ping's would.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn ping_over_a_bound_group_sends_a_group_unicast() {
        let mac = FakeMac::new(vec![[0x3c; 32]]);
        let node = test_node(mac.clone());
        let group = crate::Group::private(umsh_core::GroupKey([0x66; 32]), "trail");
        let bound = block_on_ready(node.join(&group)).unwrap();

        let peer = PublicKey([0x55; 32]);
        let pongs = Rc::new(RefCell::new(Vec::new()));
        let pong_log = pongs.clone();
        let peer_connection = bound.peer(peer);
        let _pong_subscription = peer_connection.on_pong(move |rtt_ms| {
            pong_log.borrow_mut().push(rtt_ms);
        });

        let ticket = block_on_ready(peer_connection.ping(4, &SendOptions::default())).unwrap();

        let sent = mac.take_unicasts().pop().expect("ping send");
        assert_eq!(
            sent.group,
            Some(*group.key()),
            "a group-bound ping goes out as a group unicast on that group"
        );
        assert!(sent.options.ack_requested, "the ack is the answer");

        let answered = node.resolve_ping(
            ticket.token().unwrap(),
            1_250,
            &heard_at(1_250),
            direct_answer(),
        );
        assert!(answered);
        assert_eq!(pongs.borrow().as_slice(), &[250]);
    }

    /// A new ping to a peer cancels the one still waiting: the old one's
    /// send is canceled and its answer is ignored, while the new one is
    /// answered and timed on its own.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn a_new_ping_cancels_the_one_still_waiting() {
        let mac = FakeMac::new(vec![[7u8; 32], [9u8; 32]]);
        mac.hand_out_receipts(&[5, 6]);
        let node = test_node(mac.clone());
        let peer = PublicKey([0x55; 32]);
        let peer_connection = block_on_ready(node.peer(peer)).unwrap();
        let pongs = Rc::new(RefCell::new(Vec::new()));
        let timeouts = Rc::new(RefCell::new(0));
        let pong_log = pongs.clone();
        let timeout_log = timeouts.clone();
        let _pong_subscription = node.on_pong(move |_, rtt_ms| pong_log.borrow_mut().push(rtt_ms));
        let _timeout_subscription = node.on_ping_timeout(move |_| *timeout_log.borrow_mut() += 1);

        let old = block_on_ready(peer_connection.ping(4, &SendOptions::default()))
            .unwrap()
            .token()
            .unwrap();
        let new = block_on_ready(peer_connection.ping(4, &SendOptions::default()))
            .unwrap()
            .token()
            .unwrap();
        assert_eq!(
            mac.state.borrow().cancelled.as_slice(),
            &[(LocalIdentityId(1), SendReceipt(5))]
        );

        assert!(
            !node.resolve_ping(old, 1_250, &heard_at(1_250), direct_answer()),
            "the canceled ping's answer is ignored"
        );
        assert!(pongs.borrow().is_empty());
        assert!(node.resolve_ping(new, 1_250, &heard_at(1_250), direct_answer()));
        assert_eq!(pongs.borrow().len(), 1, "the new ping is answered");
        assert!(!node.fail_ping(old) && !node.fail_ping(new));
        assert_eq!(*timeouts.borrow(), 0, "neither ping is left to time out");
    }

    /// A traced answer reports how each repeater heard the hop beyond it,
    /// unless its trace lost the signal in transit.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn a_pong_reports_the_trace_signal_the_trace_kept() {
        use umsh_core::options::{HopSignal, TraceRef};

        for (trace, expected) in [
            (
                &[0xAAu8, 0x01, 97, 65, 0xBB, 0x02, 0, 0][..],
                vec![HopSignal::from_bytes([97, 65]), HopSignal::POINT_TO_POINT],
            ),
            (&[0xFEu8, 0xAA, 0x01, 0xBB, 0x02][..], Vec::new()),
        ] {
            let mac = FakeMac::new(vec![[7u8; 32]]);
            let node = test_node(mac.clone());
            let peer = PublicKey([0x55; 32]);
            let peer_connection = block_on_ready(node.peer(peer)).unwrap();
            let seen = Rc::new(RefCell::new(None));
            let log = seen.clone();
            let _subscription = node.on_pong_with_metadata(move |_, pong| {
                *log.borrow_mut() = Some(pong.clone());
            });

            let ticket = block_on_ready(peer_connection.ping(4, &SendOptions::default())).unwrap();
            node.resolve_ping(
                ticket.token().unwrap(),
                1_250,
                &heard_at(1_250),
                crate::node::PingAnswer {
                    hop_count: Some(3),
                    trace: Some(TraceRef::parse(trace).expect("a well-formed trace")),
                    ..Default::default()
                },
            );

            let pong = seen.borrow_mut().take().expect("pong");
            assert_eq!(pong.hop_count, Some(3));
            assert_eq!(pong.route_hints.len(), 2);
            assert_eq!(pong.trace_signal, expected);
            assert!(!pong.trace_truncated);
        }
    }

    /// A ping and the host driving its node, with the ping's send given
    /// receipt 5.
    #[cfg(feature = "software-crypto")]
    fn pinging_host() -> (
        FakeMac,
        crate::Host<FakeMac>,
        crate::node::LocalNode<FakeMac>,
        PublicKey,
    ) {
        let mac = FakeMac::new(vec![[7u8; 32]]);
        mac.hand_out_receipts(&[5]);
        let mut host = crate::Host::new(mac.clone());
        let node = host.add_node(LocalIdentityId(1));
        let peer = PublicKey([0x55; 32]);
        let peer_connection = block_on_ready(node.peer(peer)).unwrap();
        let ticket = block_on_ready(peer_connection.ping(4, &SendOptions::default())).unwrap();
        assert_eq!(
            ticket.token(),
            Some(SendToken::new(LocalIdentityId(1), SendReceipt(5)))
        );
        mac.take_unicasts();
        (mac, host, node, peer)
    }

    /// A ping is answered by the acknowledgment of the send that carried
    /// it, and by no other. The pong reports how that acknowledgment
    /// arrived, and the ping's send raises no ack callback of its own.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn the_ack_of_its_send_answers_a_ping() {
        let (mac, mut host, node, peer) = pinging_host();
        let pongs = Rc::new(RefCell::new(Vec::new()));
        let log = pongs.clone();
        let _pong_subscription = node.on_pong_with_metadata(move |from, pong| {
            log.borrow_mut().push((from, pong.clone()));
        });
        let acks = Rc::new(RefCell::new(Vec::new()));
        let log = acks.clone();
        let _ack_subscription = node.on_ack_received(move |_, token| log.borrow_mut().push(token));

        // Another send of ours, acknowledged: an ack, and no pong.
        mac.script(LocalIdentityId(1), ack_of(peer, 9, 1_100));
        block_on_ready(host.step()).unwrap();
        assert!(pongs.borrow().is_empty());
        assert_eq!(
            acks.borrow().as_slice(),
            &[SendToken::new(LocalIdentityId(1), SendReceipt(9))]
        );

        let trace: &'static [u8] = &[0xAA, 0x01, 97, 65, 0xBB, 0x02, 96, 20];
        mac.script(
            LocalIdentityId(1),
            MacEventRef::AckReceived {
                peer,
                receipt: SendReceipt(5),
                route_retry: 1,
                flooded: true,
                rx: heard_at(1_250),
                hop_count: Some(3),
                trace: umsh_core::options::TraceRef::parse(trace),
                report: None,
            },
        );
        block_on_ready(host.step()).unwrap();
        let pongs = pongs.borrow();
        assert_eq!(pongs.len(), 1);
        let (from, pong) = &pongs[0];
        assert_eq!(*from, peer);
        assert_eq!(pong.round_trip_ms, 250);
        assert_eq!(pong.hop_count, Some(3));
        assert_eq!(
            pong.route_hints,
            [
                umsh_core::RepeaterHint([0xAA, 0x01]),
                umsh_core::RepeaterHint([0xBB, 0x02])
            ]
        );
        assert_eq!(pong.trace_signal.len(), 2);
        assert_eq!(pong.rssi_dbm, Some(-90));
        assert_eq!(pong.snr_centibels, Some(40));
        assert!(pong.via_route_retry);
        assert!(pong.flooded);
        #[cfg(feature = "route-report-requester")]
        assert_eq!(
            pong.forward, None,
            "a bare acknowledgment reports no way out"
        );
        assert_eq!(acks.borrow().len(), 1, "a ping's ack is its pong");
    }

    /// A ping asking for a Route Report sends the request, with a trace for
    /// the report to echo. A report fills in the way out; a bare
    /// acknowledgment answers the ping all the same.
    #[cfg(all(feature = "software-crypto", feature = "route-report-requester"))]
    #[test]
    fn a_ping_with_a_report_reads_the_way_out() {
        // The UEP-0016 vector: the copy B accepted, heard from R3 at
        // -97 dBm.
        const REPORT: &[u8] = &[
            0x0F, 0x61, 0x19, 0x03, 0x03, 0x7C, 0xF8, 0x0C, 0x65, 0xEF, 0x20, 0x12, 0x00, 0x00,
            0xC0, 0x50, 0x5A, 0x1E, 0x42, 0x78, 0x53,
        ];
        for reported in [true, false] {
            let mac = FakeMac::new(vec![[7u8; 32]]);
            mac.hand_out_receipts(&[5]);
            let mut host = crate::Host::new(mac.clone());
            let node = host.add_node(LocalIdentityId(1));
            let peer = PublicKey([0x55; 32]);
            let peer_connection = block_on_ready(node.peer(peer)).unwrap();
            block_on_ready(peer_connection.ping_with_report(3, &SendOptions::default())).unwrap();
            let sent = mac.take_unicasts().pop().expect("the request");
            assert_eq!(sent.payload, [0x02, 0x0E, 0xA5, 0xA5, 0xA5]);
            assert!(sent.options.ack_requested && sent.options.trace);

            let pongs = Rc::new(RefCell::new(Vec::new()));
            let log = pongs.clone();
            let _subscription =
                node.on_pong_with_metadata(move |_, pong| log.borrow_mut().push(pong.clone()));
            mac.script(
                LocalIdentityId(1),
                MacEventRef::AckReceived {
                    peer,
                    receipt: SendReceipt(5),
                    route_retry: 0,
                    flooded: false,
                    rx: heard_at(1_250),
                    hop_count: Some(4),
                    trace: None,
                    report: reported
                        .then(|| umsh_core::route_report::RouteReport::parse(REPORT).unwrap()),
                },
            );
            block_on_ready(host.step()).unwrap();
            let pongs = pongs.borrow();
            assert_eq!(pongs.len(), 1, "reported={reported}");
            if !reported {
                assert_eq!(pongs[0].forward, None);
                continue;
            }
            let forward = pongs[0].forward.clone().expect("the way out");
            assert_eq!(forward.hop_count, Some(4));
            assert_eq!(
                forward.route_hints,
                [
                    umsh_core::RepeaterHint([0xC0, 0x50]),
                    umsh_core::RepeaterHint([0x20, 0x12]),
                    umsh_core::RepeaterHint([0xF8, 0x0C]),
                ]
            );
            // A→R1, R1→R2 (unmeasured), R2→R3; then R3→B.
            let readings: Vec<_> = forward
                .trace_signal
                .iter()
                .map(|signal| (signal.rssi_dbm(), signal.snr_centibels()))
                .collect();
            assert_eq!(
                readings,
                [(Some(-90), Some(75)), (None, None), (Some(-101), Some(-43))]
            );
            assert_eq!(
                (forward.rssi_dbm, forward.snr_centibels),
                (Some(-97), Some(63))
            );
            assert!(forward.accepted && !forward.trace_truncated);
        }
    }

    /// An Echo Response answers no ping: it is an ordinary MAC command to
    /// whoever listens for one.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn an_echo_response_answers_no_ping() {
        let (mac, mut host, node, peer) = pinging_host();
        let pongs = Rc::new(RefCell::new(0));
        let log = pongs.clone();
        let _pong_subscription = node.on_pong(move |_, _| *log.borrow_mut() += 1);
        let commands = Rc::new(RefCell::new(Vec::new()));
        let log = commands.clone();
        let _command_subscription =
            node.on_mac_command(move |_, command| log.borrow_mut().push(command.clone()));

        let echo: &'static [u8] = &[umsh_core::PayloadType::MacCommand as u8, 5, 7, 7];
        mac.script(
            LocalIdentityId(1),
            MacEventRef::Received(test_unicast_packet(peer, echo)),
        );
        block_on_ready(host.step()).unwrap();

        assert_eq!(*pongs.borrow(), 0);
        assert_eq!(
            commands.borrow().as_slice(),
            &[OwnedMacCommand::EchoResponse { data: vec![7, 7] }]
        );
    }

    /// The MAC answers a Route Report Request and reads a Route Report
    /// itself: the node sends nothing for either, and passes them to its
    /// command handlers as it does any command.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn the_node_answers_no_route_report_command() {
        let (mac, mut host, node, peer) = pinging_host();
        let commands = Rc::new(RefCell::new(Vec::new()));
        let log = commands.clone();
        let _command_subscription =
            node.on_mac_command(move |_, command| log.borrow_mut().push(command.clone()));
        let request: &'static [u8] = &[umsh_core::PayloadType::MacCommand as u8, 0x0E];
        let report: &'static [u8] = &[
            umsh_core::PayloadType::MacCommand as u8,
            0x0F,
            0x4B,
            0x28,
            0x00,
            0x02,
        ];
        for payload in [request, report] {
            mac.script(
                LocalIdentityId(1),
                MacEventRef::Received(test_unicast_packet(peer, payload)),
            );
            block_on_ready(host.step()).unwrap();
        }
        assert!(mac.take_unicasts().is_empty());
        assert_eq!(
            commands.borrow().as_slice(),
            &[
                OwnedMacCommand::RouteReportRequest,
                OwnedMacCommand::RouteReport {
                    body: report[2..].to_vec()
                },
            ]
        );
    }

    /// A ping the MAC gave up on, unacknowledged or never aired, times out
    /// then and there, and as a ping: no ack timeout is reported for it.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn a_ping_the_mac_gave_up_on_times_out_at_once() {
        for abandoned in [false, true] {
            let (mac, mut host, node, peer) = pinging_host();
            let timeouts = Rc::new(RefCell::new(Vec::new()));
            let log = timeouts.clone();
            let _subscription = node.on_ping_timeout(move |peer| log.borrow_mut().push(peer));
            let ack_timeouts = Rc::new(RefCell::new(0));
            let log = ack_timeouts.clone();
            let _ack_subscription = node.on_ack_timeout(move |_, _| *log.borrow_mut() += 1);

            let event = if abandoned {
                MacEventRef::TxAbandoned {
                    identity_id: LocalIdentityId(1),
                    receipt: Some(SendReceipt(5)),
                    reason: umsh_mac::TxAbandonReason::ChannelBusy,
                }
            } else {
                MacEventRef::AckTimeout {
                    peer,
                    receipt: SendReceipt(5),
                }
            };
            mac.script(LocalIdentityId(1), event);
            block_on_ready(host.step()).unwrap();
            assert_eq!(timeouts.borrow().as_slice(), &[peer]);
            assert_eq!(*ack_timeouts.borrow(), 0);

            mac.state.borrow_mut().now_ms = 100_000;
            block_on_ready(host.step()).unwrap();
            assert_eq!(timeouts.borrow().len(), 1, "it timed out once");
        }
    }

    /// A ping names this node in full until the peer has acknowledged us,
    /// since a peer without our key cannot resolve the hint and drops the
    /// ping unanswered. An unanswered ping puts that in doubt again until
    /// a ping is answered.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn a_ping_names_us_in_full_until_the_peer_is_known_to_hold_our_key() {
        let mac = FakeMac::new(vec![[7u8; 32]]);
        mac.hand_out_receipts(&[5, 6, 7, 8]);
        let mut host = crate::Host::new(mac.clone());
        let node = host.add_node(LocalIdentityId(1));
        let peer = PublicKey([0x55; 32]);
        let connection = block_on_ready(node.peer(peer)).unwrap();
        let ping_full_source = || {
            block_on_ready(connection.ping(0, &SendOptions::default())).unwrap();
            mac.take_unicasts()
                .pop()
                .expect("ping send")
                .options
                .full_source
        };

        assert!(ping_full_source(), "never acknowledged");
        mac.state.borrow_mut().acknowledged.push(peer);
        assert!(!ping_full_source(), "acknowledged: the hint resolves");

        mac.script(
            LocalIdentityId(1),
            MacEventRef::AckTimeout {
                peer,
                receipt: SendReceipt(6),
            },
        );
        block_on_ready(host.step()).unwrap();
        assert!(ping_full_source(), "unanswered: the peer may have lost us");

        mac.script(LocalIdentityId(1), ack_of(peer, 7, 1_500));
        block_on_ready(host.step()).unwrap();
        assert!(!ping_full_source(), "answered again");
    }

    /// A ping's round trip runs from when it last began to air to when its
    /// acknowledgment was heard: neither the queue nor a copy that went
    /// unanswered counts. The copies are counted beside it, with the time
    /// since the first, so a ping that needed two does not pass for one
    /// that got through at once.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn a_pongs_round_trip_runs_from_the_last_airing() {
        let (mac, mut host, node, peer) = pinging_host();
        let rtts = Rc::new(RefCell::new(Vec::new()));
        let log = rtts.clone();
        let _subscription = node.on_pong(move |_, rtt_ms| log.borrow_mut().push(rtt_ms));
        let counts = Rc::new(RefCell::new(Vec::new()));
        let log = counts.clone();
        let _metadata_subscription = node.on_pong_with_metadata(move |_, pong| {
            log.borrow_mut().push((pong.transmissions, pong.total_ms));
        });
        for began_ms in [1_400, 3_000] {
            mac.script(
                LocalIdentityId(1),
                MacEventRef::Transmitted {
                    identity_id: LocalIdentityId(1),
                    receipt: Some(SendReceipt(5)),
                    wire_bytes: &[],
                    began_ms,
                },
            );
            block_on_ready(host.step()).unwrap();
        }

        mac.script(LocalIdentityId(1), ack_of(peer, 5, 3_600));
        block_on_ready(host.step()).unwrap();
        assert_eq!(rtts.borrow().as_slice(), &[600]);
        assert_eq!(counts.borrow().as_slice(), &[(Some(2), 2_200)]);
    }

    /// A ping waits on the MAC however long the MAC takes: nothing here
    /// times it out or cancels its send, so the acknowledgment a Route
    /// Retry earns, long after the first airing, still answers it.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn a_ping_waits_out_the_macs_route_recovery() {
        let (mac, mut host, node, peer) = pinging_host();
        let timeouts = Rc::new(RefCell::new(0));
        let log = timeouts.clone();
        let _timeout_subscription = node.on_ping_timeout(move |_| *log.borrow_mut() += 1);
        let pongs = Rc::new(RefCell::new(Vec::new()));
        let log = pongs.clone();
        let _pong_subscription =
            node.on_pong_with_metadata(move |_, pong| log.borrow_mut().push(pong.clone()));

        // Two minutes with no word from the MAC.
        mac.state.borrow_mut().now_ms = 120_000;
        block_on_ready(host.step()).unwrap();
        assert_eq!(*timeouts.borrow(), 0);
        assert!(mac.state.borrow().cancelled.is_empty());

        // The Route Retry airs, and its acknowledgment comes back.
        mac.script(
            LocalIdentityId(1),
            MacEventRef::Transmitted {
                identity_id: LocalIdentityId(1),
                receipt: Some(SendReceipt(5)),
                wire_bytes: &[],
                began_ms: 121_000,
            },
        );
        block_on_ready(host.step()).unwrap();
        mac.script(
            LocalIdentityId(1),
            MacEventRef::AckReceived {
                peer,
                receipt: SendReceipt(5),
                route_retry: 1,
                flooded: true,
                rx: heard_at(128_000),
                hop_count: Some(4),
                trace: None,
                report: None,
            },
        );
        block_on_ready(host.step()).unwrap();

        let pongs = pongs.borrow();
        assert_eq!(pongs.len(), 1);
        assert_eq!(pongs[0].round_trip_ms, 7_000);
        assert!(pongs[0].via_route_retry);
        assert_eq!(*timeouts.borrow(), 0);
    }

    #[cfg(feature = "software-crypto")]
    #[test]
    fn pfs_routed_send_tracks_ack_against_ephemeral_identity() {
        use crate::node::{LocalNode, LocalNodeState, NodeMembership};

        let mac = FakeMac::new(vec![[7u8; 32], [9u8; 32]]);
        let dispatcher = Rc::new(RefCell::new(crate::dispatch::EventDispatcher::new()));
        let membership = Rc::new(RefCell::new(NodeMembership::new()));
        let state = Rc::new(RefCell::new(LocalNodeState::new()));
        let node = LocalNode::new(
            LocalIdentityId(1),
            mac.clone(),
            dispatcher.clone(),
            membership,
            state,
        );

        let peer = PublicKey([0x55; 32]);
        let peer_connection = block_on_ready(node.peer(peer)).unwrap();
        let options = SendOptions::default().with_ack_requested(true);

        block_on_ready(node.request_pfs(&peer, 60, &options)).unwrap();
        let request = mac.take_unicasts().pop().expect("request send");
        // The handshake goes under the long-term keys, with the MIC asked for.
        assert_eq!(request.options.mic_size, options.mic_size);
        let request_command = parse_owned_mac_command(&request.payload);
        let request_ephemeral = match request_command {
            OwnedMacCommand::PfsSessionRequest { ephemeral_key, .. } => ephemeral_key,
            other => panic!("unexpected request payload: {other:?}"),
        };
        // A requested session has no address yet: nothing is sent to it
        // until the response names the peer's half.
        assert!(node.pfs_local_keys().is_empty());

        block_on_ready(node.handle_pfs_command(
            &peer,
            frame(),
            &OwnedMacCommand::PfsSessionResponse {
                ephemeral_key: PublicKey([0x44; 32]),
                duration_minutes: 60,
            },
            &options,
        ))
        .unwrap();
        assert_eq!(node.pfs_local_keys(), vec![request_ephemeral]);

        let payload = encode_text_payload("hello over pfs");
        let ticket = block_on_ready(peer_connection.send(&payload, &options)).unwrap();
        let sent = mac.take_unicasts().pop().expect("pfs-routed send");
        assert_eq!(sent.from, LocalIdentityId(10));
        assert_eq!(sent.to, PublicKey([0x44; 32]));
        assert_eq!(sent.options.mic_size, crate::PFS_MIC_SIZE);
        assert_eq!(crate::PFS_MIC_SIZE.byte_len(), 4);
        assert!(
            sent.options.ack_requested,
            "only the MIC size and the source form are overridden"
        );

        // Sent outside the session, the same options keep their MIC.
        block_on_ready(node.send_with_secrecy(&peer, &payload, &options, false)).unwrap();
        let long_term = mac.take_unicasts().pop().expect("long-term send");
        assert_eq!(long_term.from, LocalIdentityId(1));
        assert_eq!(long_term.options.mic_size, options.mic_size);

        let pairwise_from_pfs = PublicKey([0x44; 32]);
        dispatcher.borrow_mut().dispatch_ticket_state(
            sent.from,
            &MacEventRef::AckReceived {
                peer: pairwise_from_pfs,
                receipt: SendReceipt(42),
                route_retry: 0,
                flooded: false,
                rx: Default::default(),
                hop_count: None,
                trace: None,
                report: None,
            },
        );
        assert!(ticket.was_acked());
        assert!(ticket.is_finished());
    }

    /// A send under a session names its source by hint, whatever the
    /// caller's options say: both ends already hold the session's keys. So
    /// do the handshake and its End, which only contacts exchange; a send
    /// outside a session keeps the full source asked for.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn a_session_send_names_its_source_by_hint() {
        let mac = FakeMac::new(vec![[7u8; 32], [9u8; 32]]);
        let node = test_node(mac.clone());
        let peer = PublicKey([0x55; 32]);
        let peer_connection = block_on_ready(node.peer(peer)).unwrap();
        let options = SendOptions::default()
            .with_ack_requested(true)
            .with_full_source();

        block_on_ready(node.request_pfs(&peer, 60, &options)).unwrap();
        let request = mac.take_unicasts().pop().expect("request send");
        assert!(!request.options.full_source);
        block_on_ready(node.handle_pfs_command(
            &peer,
            frame(),
            &OwnedMacCommand::PfsSessionResponse {
                ephemeral_key: PublicKey([0x44; 32]),
                duration_minutes: 60,
            },
            &options,
        ))
        .unwrap();

        let payload = encode_text_payload("hello over pfs");
        block_on_ready(peer_connection.send(&payload, &options)).unwrap();
        let sent = mac.take_unicasts().pop().expect("session send");
        assert_eq!(sent.to, PublicKey([0x44; 32]));
        assert!(!sent.options.full_source);

        // Outside the session, the full source asked for stands.
        block_on_ready(node.send_with_secrecy(&peer, &payload, &options, false)).unwrap();
        let long_term = mac.take_unicasts().pop().expect("long-term send");
        assert!(long_term.options.full_source);

        block_on_ready(node.end_pfs(&peer, &options)).unwrap();
        let end = mac.take_unicasts().pop().expect("end send");
        assert_eq!(end.from, LocalIdentityId(1));
        assert!(!end.options.full_source);
    }

    /// A send in flight under a session that ends fails then and there: the
    /// session identity is gone from the MAC, and no ack or timeout will
    /// ever arrive for it.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn pfs_session_end_fails_its_sends_in_flight_at_once() {
        use crate::node::{LocalNode, LocalNodeState, NodeMembership};

        let mac = FakeMac::new(vec![[7u8; 32], [9u8; 32]]);
        let dispatcher = Rc::new(RefCell::new(crate::dispatch::EventDispatcher::new()));
        let node = LocalNode::new(
            LocalIdentityId(1),
            mac.clone(),
            dispatcher.clone(),
            Rc::new(RefCell::new(NodeMembership::new())),
            Rc::new(RefCell::new(LocalNodeState::new())),
        );
        let peer = PublicKey([0x55; 32]);
        let peer_connection = block_on_ready(node.peer(peer)).unwrap();
        let options = SendOptions::default().with_ack_requested(true);
        block_on_ready(node.request_pfs(&peer, 60, &options)).unwrap();
        block_on_ready(node.handle_pfs_command(
            &peer,
            frame(),
            &OwnedMacCommand::PfsSessionResponse {
                ephemeral_key: PublicKey([0x44; 32]),
                duration_minutes: 60,
            },
            &options,
        ))
        .unwrap();
        let payload = encode_text_payload("in flight");
        let ticket = block_on_ready(peer_connection.send(&payload, &options)).unwrap();
        let session_id = ticket.token().unwrap().identity_id;
        assert_eq!(session_id, LocalIdentityId(10));
        assert!(!ticket.is_finished());

        block_on_ready(node.end_pfs(&peer, &options)).unwrap();

        assert_eq!(mac.state.borrow().removed_ephemerals, vec![session_id]);
        assert!(ticket.has_failed() && ticket.session_ended());
        assert!(ticket.is_finished());
    }

    /// Failing a removed identity's tickets leaves finished ones as they
    /// were and other identities' alone, and forgets them: a later identity
    /// in the same slot starts its receipts over, and its events must not
    /// reach them.
    #[test]
    fn failing_an_identity_finishes_only_its_open_tickets_and_forgets_them() {
        use crate::dispatch::EventDispatcher;
        use crate::ticket::SendProgressTicket;

        let mut dispatcher = EventDispatcher::new();
        let mut ticket = |identity: u8, receipt: u32| {
            let token = SendToken::new(LocalIdentityId(identity), SendReceipt(receipt));
            SendProgressTicket::new(token, dispatcher.register_ticket(token, false))
        };
        let acked = ticket(10, 1);
        let open = ticket(10, 2);
        let other = ticket(1, 2);
        let ack = |receipt| MacEventRef::AckReceived {
            peer: PublicKey([0x44; 32]),
            receipt: SendReceipt(receipt),
            route_retry: 0,
            flooded: false,
            rx: Default::default(),
            hop_count: None,
            trace: None,
            report: None,
        };
        dispatcher.dispatch_ticket_state(LocalIdentityId(10), &ack(1));

        dispatcher.fail_identity(LocalIdentityId(10));

        assert!(acked.was_acked() && !acked.has_failed() && !acked.session_ended());
        assert!(open.has_failed() && open.session_ended() && open.is_finished());
        assert!(!other.is_finished());
        dispatcher.dispatch_ticket_state(LocalIdentityId(10), &ack(2));
        assert!(!open.was_acked());
    }

    #[cfg(feature = "software-crypto")]
    #[test]
    fn pfs_accepted_session_reports_its_local_address_until_it_ends() {
        use crate::node::{LocalNode, LocalNodeState, NodeMembership};

        let mac = FakeMac::new(vec![[7u8; 32]]);
        let dispatcher = Rc::new(RefCell::new(crate::dispatch::EventDispatcher::new()));
        let membership = Rc::new(RefCell::new(NodeMembership::new()));
        let state = Rc::new(RefCell::new(LocalNodeState::new()));
        let node = LocalNode::new(
            LocalIdentityId(1),
            mac.clone(),
            dispatcher,
            membership,
            state,
        );

        let peer = PublicKey([0x55; 32]);
        let options = SendOptions::default().with_ack_requested(true);
        block_on_ready(node.peer(peer)).unwrap();
        block_on_ready(node.handle_pfs_command(
            &peer,
            frame(),
            &OwnedMacCommand::PfsSessionRequest {
                ephemeral_key: PublicKey([0x44; 32]),
                duration_minutes: 60,
            },
            &options,
        ))
        .unwrap();
        let response = mac.take_unicasts().pop().expect("response send");
        let local = match parse_owned_mac_command(&response.payload) {
            OwnedMacCommand::PfsSessionResponse { ephemeral_key, .. } => ephemeral_key,
            other => panic!("unexpected response payload: {other:?}"),
        };
        assert_eq!(node.pfs_local_keys(), vec![local]);

        block_on_ready(node.handle_pfs_command(
            &peer,
            frame(),
            &OwnedMacCommand::EndPfsSession,
            &options,
        ))
        .unwrap();
        assert!(node.pfs_local_keys().is_empty());
    }

    #[cfg(feature = "software-crypto")]
    #[test]
    fn pfs_session_manager_request_and_teardown() {
        use crate::{node::LocalNodeState, pfs};

        let mac = FakeMac::new(vec![[3u8; 32]]);
        let peer_long_term = PublicKey([0x55; 32]);
        let options = SendOptions::default().with_ack_requested(true);

        let state = RefCell::new(LocalNodeState::new());
        block_on_ready(pfs::request_session(
            &state,
            &mac,
            LocalIdentityId(1),
            &peer_long_term,
            60,
            &options,
        ))
        .unwrap();

        let sent = mac.take_unicasts();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].from, LocalIdentityId(1));
        assert_eq!(sent[0].to, peer_long_term);
        assert_eq!(
            parse_owned_mac_command(&sent[0].payload),
            OwnedMacCommand::PfsSessionRequest {
                ephemeral_key: *SoftwareIdentity::from_secret_bytes(&[3u8; 32]).public_key(),
                duration_minutes: 60,
            }
        );

        assert!(
            block_on_ready(pfs::end_session(
                &state,
                &mac,
                LocalIdentityId(1),
                &peer_long_term,
                true,
                &options,
            ))
            .unwrap()
        );
        let sent = mac.take_unicasts();
        assert_eq!(sent.len(), 1);
        assert_eq!(
            parse_owned_mac_command(&sent[0].payload),
            OwnedMacCommand::EndPfsSession
        );
    }

    #[cfg(feature = "software-crypto")]
    #[test]
    fn pfs_end_session_errors_when_missing() {
        use crate::{node::LocalNodeState, pfs};

        let mac = FakeMac::new(Vec::new());
        let options = SendOptions::default();
        let state = RefCell::new(LocalNodeState::new());

        let error = block_on_ready(pfs::end_session(
            &state,
            &mac,
            LocalIdentityId(1),
            &PublicKey([0x77; 32]),
            true,
            &options,
        ))
        .unwrap_err();
        assert!(matches!(error, crate::NodeError::PfsSessionMissing));
    }

    #[cfg(feature = "software-crypto")]
    #[test]
    fn pfs_responder_answers_with_a_finite_lifetime() {
        use crate::node::LocalNodeState;
        use crate::pfs::{self, MAX_PFS_SESSION_MINUTES};

        // Zero, which no node may send, and a request past the ceiling both
        // come back as the ceiling; anything else is accepted as asked.
        for (requested, accepted) in [
            (0u16, MAX_PFS_SESSION_MINUTES),
            (MAX_PFS_SESSION_MINUTES + 1, MAX_PFS_SESSION_MINUTES),
            (u16::MAX, MAX_PFS_SESSION_MINUTES),
            (MAX_PFS_SESSION_MINUTES, MAX_PFS_SESSION_MINUTES),
            (45, 45),
        ] {
            let mac = FakeMac::new(vec![[3u8; 32]]);
            let options = SendOptions::default();
            let state = RefCell::new(LocalNodeState::new());
            block_on_ready(mac.add_peer(PublicKey([0x55; 32]))).unwrap();
            block_on_ready(pfs::accept_request(
                &state,
                &mac,
                LocalIdentityId(1),
                PublicKey([0x55; 32]),
                PublicKey([0x44; 32]),
                requested,
                frame(),
                &options,
            ))
            .unwrap();

            let sent = mac.take_unicasts();
            let OwnedMacCommand::PfsSessionResponse {
                duration_minutes, ..
            } = parse_owned_mac_command(&sent[0].payload)
            else {
                panic!("expected a PFS response");
            };
            assert_eq!(duration_minutes, accepted, "requested {requested}");
            assert_eq!(
                state.borrow().pfs.sessions()[0].expires_ms - mac.state.borrow().now_ms,
                u64::from(accepted) * 60_000,
                "requested {requested}"
            );
        }
    }

    #[cfg(feature = "software-crypto")]
    #[test]
    fn pfs_zero_duration_never_means_forever() {
        use crate::node::LocalNodeState;
        use crate::pfs::{self, MAX_PFS_SESSION_MINUTES};

        let mac = FakeMac::new(vec![[3u8; 32]]);
        let peer = PublicKey([0x55; 32]);
        let options = SendOptions::default();
        let state = RefCell::new(LocalNodeState::new());

        // The initiator never puts 0 on the wire.
        block_on_ready(pfs::request_session(
            &state,
            &mac,
            LocalIdentityId(1),
            &peer,
            0,
            &options,
        ))
        .unwrap();
        let sent = mac.take_unicasts();
        assert!(matches!(
            parse_owned_mac_command(&sent[0].payload),
            OwnedMacCommand::PfsSessionRequest {
                duration_minutes: MAX_PFS_SESSION_MINUTES,
                ..
            }
        ));

        // A response that names 0 anyway still yields a session that ends.
        block_on_ready(pfs::accept_response(
            &state,
            &mac,
            LocalIdentityId(1),
            peer,
            PublicKey([0x44; 32]),
            0,
            frame(),
            &options,
        ))
        .unwrap();
        let expires_ms = state.borrow().pfs.sessions()[0].expires_ms;
        assert_eq!(
            expires_ms - mac.state.borrow().now_ms,
            u64::from(MAX_PFS_SESSION_MINUTES) * 60_000
        );
        assert_eq!(
            block_on_ready(pfs::expire_sessions(&state, &mac, expires_ms)).unwrap(),
            vec![peer]
        );
    }

    #[cfg(feature = "software-crypto")]
    #[test]
    fn pfs_session_ended_during_activation_stays_ended() {
        let mac = FakeMac::new(vec![[7u8; 32]]);
        let node = test_node(mac.clone());
        let peer = PublicKey([0x55; 32]);
        let options = SendOptions::default();
        block_on_ready(node.request_pfs(&peer, 60, &options)).unwrap();

        // The response is underway when the user ends the session.
        mac.state.borrow_mut().hold_add_peer = true;
        let response = OwnedMacCommand::PfsSessionResponse {
            ephemeral_key: PublicKey([0x44; 32]),
            duration_minutes: 60,
        };
        let mut accepting = pin!(node.handle_pfs_command(&peer, frame(), &response, &options));
        assert!(parks(accepting.as_mut()));
        block_on_ready(node.end_pfs(&peer, &options)).unwrap();
        mac.state.borrow_mut().hold_add_peer = false;

        assert!(block_on_ready(accepting).unwrap().is_none());
        assert!(node.pfs_local_keys().is_empty());
        assert!(matches!(
            block_on_ready(node.pfs_status(&peer)).unwrap(),
            crate::PfsStatus::Inactive
        ));
        assert_eq!(
            mac.state.borrow().removed_ephemerals,
            vec![LocalIdentityId(10)]
        );
    }

    #[cfg(feature = "software-crypto")]
    #[test]
    fn pfs_session_ended_while_answering_gets_no_response() {
        let mac = FakeMac::new(vec![[7u8; 32]]);
        let node = test_node(mac.clone());
        let peer = PublicKey([0x55; 32]);
        let options = SendOptions::default();
        block_on_ready(node.peer(peer)).unwrap();

        mac.state.borrow_mut().hold_add_peer = true;
        let request = OwnedMacCommand::PfsSessionRequest {
            ephemeral_key: PublicKey([0x44; 32]),
            duration_minutes: 60,
        };
        let mut accepting = pin!(node.handle_pfs_command(&peer, frame(), &request, &options));
        assert!(parks(accepting.as_mut()));
        block_on_ready(node.end_pfs(&peer, &options)).unwrap();
        mac.state.borrow_mut().hold_add_peer = false;

        assert!(block_on_ready(accepting).unwrap().is_none());
        let sent = mac.take_unicasts();
        assert_eq!(sent.len(), 1);
        assert_eq!(
            parse_owned_mac_command(&sent[0].payload),
            OwnedMacCommand::EndPfsSession
        );
        assert!(node.pfs_local_keys().is_empty());
        assert_eq!(
            mac.state.borrow().removed_ephemerals,
            vec![LocalIdentityId(10)]
        );
    }

    #[cfg(feature = "software-crypto")]
    #[test]
    fn pfs_session_being_answered_holds_its_place_in_the_table() {
        let mac = FakeMac::new(vec![[1u8; 32], [2u8; 32], [3u8; 32], [4u8; 32], [5u8; 32]]);
        let node = test_node(mac.clone());
        let options = SendOptions::default();
        for peer in 1..=3 {
            block_on_ready(node.request_pfs(&PublicKey([peer; 32]), 60, &options)).unwrap();
        }

        let answered = PublicKey([0x44; 32]);
        block_on_ready(node.peer(answered)).unwrap();
        mac.state.borrow_mut().hold_add_peer = true;
        let request = OwnedMacCommand::PfsSessionRequest {
            ephemeral_key: PublicKey([0x45; 32]),
            duration_minutes: 60,
        };
        let mut accepting = pin!(node.handle_pfs_command(&answered, frame(), &request, &options));
        assert!(parks(accepting.as_mut()));

        let refused = block_on_ready(node.request_pfs(&PublicKey([9; 32]), 60, &options));
        assert!(matches!(
            refused,
            Err(crate::NodeError::PfsSessionTableFull)
        ));

        mac.state.borrow_mut().hold_add_peer = false;
        assert!(block_on_ready(accepting).unwrap().is_some());
        assert_eq!(node.state().borrow().pfs.sessions().len(), 4);
    }

    #[cfg(feature = "software-crypto")]
    #[test]
    fn pfs_repeated_request_replaces_the_session_and_its_identity() {
        let mac = FakeMac::new(vec![[7u8; 32], [8u8; 32]]);
        let node = test_node(mac.clone());
        let peer = PublicKey([0x55; 32]);
        let options = SendOptions::default();
        let request = |key: u8| OwnedMacCommand::PfsSessionRequest {
            ephemeral_key: PublicKey([key; 32]),
            duration_minutes: 60,
        };

        block_on_ready(node.peer(peer)).unwrap();

        block_on_ready(node.handle_pfs_command(&peer, frame(), &request(0x44), &options)).unwrap();
        let first = node.pfs_local_keys();
        mac.state.borrow_mut().now_ms += 60_000;
        block_on_ready(node.handle_pfs_command(&peer, frame(), &request(0x45), &options)).unwrap();

        assert_eq!(node.pfs_local_keys().len(), 1);
        assert_ne!(node.pfs_local_keys(), first);
        assert_eq!(
            mac.state.borrow().removed_ephemerals,
            vec![LocalIdentityId(10)]
        );
        // The replaced session's peer slot went with it.
        let peers: Vec<PublicKey> = mac.state.borrow().peers.iter().map(|(k, _)| *k).collect();
        assert_eq!(peers, vec![peer, PublicKey([0x45; 32])]);
    }

    /// A repeat of the request that opened the session, under the same
    /// ephemeral key, gets the response it got before, on the carriage the
    /// repeat came on, and opens nothing.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn pfs_repeated_request_under_the_same_key_gets_the_same_response() {
        let mac = FakeMac::new(vec![[7u8; 32], [8u8; 32]]);
        let node = test_node(mac.clone());
        let peer = PublicKey([0x55; 32]);
        let group = GroupKey([0x33; 32]);
        let options = SendOptions::default();
        let request = |duration_minutes| OwnedMacCommand::PfsSessionRequest {
            ephemeral_key: PublicKey([0x44; 32]),
            duration_minutes,
        };
        block_on_ready(node.peer(peer)).unwrap();

        block_on_ready(node.handle_pfs_command(&peer, frame(), &request(45), &options)).unwrap();
        let first = node.pfs_local_keys();
        let answered = mac.take_unicasts();
        // Inside the rate limit's window, and asking for another lifetime.
        let repeat =
            block_on_ready(node.handle_pfs_command(&peer, on_group(group), &request(90), &options));

        assert!(repeat.unwrap().is_none());
        let again = mac.take_unicasts();
        assert_eq!(again.len(), 1);
        assert_eq!(again[0].payload, answered[0].payload);
        assert_eq!(again[0].group, Some(group));
        assert_eq!(node.pfs_local_keys(), first);
        assert_eq!(node.state().borrow().pfs.sessions().len(), 1);
        assert!(mac.state.borrow().removed_ephemerals.is_empty());
        assert_eq!(node.pfs_refused_ephemeral_keys(), 0);
        assert_eq!(node.pfs_rate_limited_requests(), 0);
    }

    /// Only a contact may open a session: a stranger, or a peer the MAC
    /// learned without the application adding it, is refused and counted.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn pfs_request_from_a_peer_that_is_not_a_contact_is_refused() {
        let mac = FakeMac::new(vec![[7u8; 32]]);
        let node = test_node(mac.clone());
        let options = SendOptions::default();
        let stranger = PublicKey([0x55; 32]);
        let learned = PublicKey([0x56; 32]);
        block_on_ready(mac.ensure_transient_peer(&learned));
        let request = OwnedMacCommand::PfsSessionRequest {
            ephemeral_key: PublicKey([0x44; 32]),
            duration_minutes: 60,
        };

        for requester in [&stranger, &learned] {
            let answered =
                block_on_ready(node.handle_pfs_command(requester, frame(), &request, &options));
            assert!(answered.unwrap().is_none());
        }

        assert!(mac.take_unicasts().is_empty());
        assert!(node.state().borrow().pfs.sessions().is_empty());
        assert_eq!(node.pfs_refused_requesters(), 2);
        let peers: Vec<PublicKey> = mac.state.borrow().peers.iter().map(|(k, _)| *k).collect();
        assert_eq!(peers, vec![learned]);
    }

    /// A contact opens at most one session a minute: a further request is
    /// refused and counted, and leaves the standing session in place.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn pfs_requests_from_one_peer_are_limited_to_one_a_minute() {
        let mac = FakeMac::new(vec![[7u8; 32], [8u8; 32], [9u8; 32]]);
        let node = test_node(mac.clone());
        let peer = PublicKey([0x55; 32]);
        let other = PublicKey([0x66; 32]);
        let options = SendOptions::default();
        let request = |key: u8| OwnedMacCommand::PfsSessionRequest {
            ephemeral_key: PublicKey([key; 32]),
            duration_minutes: 60,
        };
        block_on_ready(node.peer(peer)).unwrap();
        block_on_ready(node.peer(other)).unwrap();

        let opened =
            block_on_ready(node.handle_pfs_command(&peer, frame(), &request(0x44), &options));
        assert!(opened.unwrap().is_some());
        let first = node.pfs_local_keys();
        mac.take_unicasts();

        mac.state.borrow_mut().now_ms += 59_999;
        let early =
            block_on_ready(node.handle_pfs_command(&peer, frame(), &request(0x45), &options));
        assert!(early.unwrap().is_none());
        assert!(mac.take_unicasts().is_empty());
        assert_eq!(node.pfs_local_keys(), first);
        assert_eq!(node.pfs_rate_limited_requests(), 1);

        // Another peer has its own window.
        let theirs =
            block_on_ready(node.handle_pfs_command(&other, frame(), &request(0x46), &options));
        assert!(theirs.unwrap().is_some());

        mac.state.borrow_mut().now_ms += 1;
        let later =
            block_on_ready(node.handle_pfs_command(&peer, frame(), &request(0x47), &options));
        assert!(later.unwrap().is_some());
        assert_eq!(node.pfs_rate_limited_requests(), 1);
    }

    /// A peer whose session this node ended may ask for another at once:
    /// the churn is not theirs. One that ended its session itself still
    /// waits out the minute.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn pfs_a_session_this_node_ended_may_be_asked_for_again_at_once() {
        let mac = FakeMac::new(vec![[7u8; 32], [8u8; 32], [9u8; 32]]);
        let node = test_node(mac.clone());
        let peer = PublicKey([0x55; 32]);
        let options = SendOptions::default();
        let request = |key: u8| OwnedMacCommand::PfsSessionRequest {
            ephemeral_key: PublicKey([key; 32]),
            duration_minutes: 60,
        };
        block_on_ready(node.peer(peer)).unwrap();
        let ask = |key| {
            block_on_ready(node.handle_pfs_command(&peer, frame(), &request(key), &options))
                .unwrap()
                .is_some()
        };

        assert!(ask(0x44));
        block_on_ready(node.end_pfs(&peer, &options)).unwrap();
        assert!(ask(0x45), "this node ended it");

        let end = OwnedMacCommand::EndPfsSession;
        block_on_ready(node.handle_pfs_command(&peer, frame(), &end, &options)).unwrap();
        assert!(node.pfs_local_keys().is_empty());
        assert!(!ask(0x46), "the peer ended it");
        assert_eq!(node.pfs_rate_limited_requests(), 1);
    }

    #[cfg(feature = "software-crypto")]
    #[test]
    fn pfs_sessions_give_back_their_peer_slots() {
        let random_blocks = (1..=20u8).map(|n| [n; 32]).collect();
        let mac = FakeMac::new(random_blocks);
        let node = test_node(mac.clone());
        let options = SendOptions::default();
        block_on_ready(node.peer(PublicKey([0xC0; 32]))).unwrap();
        for n in 0..20u8 {
            block_on_ready(node.peer(PublicKey([0x80 + n; 32]))).unwrap();
        }
        let registered = mac.state.borrow().peers.len();

        for n in 0..20u8 {
            let peer = PublicKey([0x80 + n; 32]);
            let peer_ephemeral = PublicKey([0x20 + n; 32]);
            if n % 2 == 0 {
                // Answered: the peer asks, and later ends it.
                let request = OwnedMacCommand::PfsSessionRequest {
                    ephemeral_key: peer_ephemeral,
                    duration_minutes: 60,
                };
                let opened =
                    block_on_ready(node.handle_pfs_command(&peer, frame(), &request, &options));
                assert!(opened.unwrap().is_some());
                assert_eq!(mac.state.borrow().peers.len(), registered + 1);
                let end = OwnedMacCommand::EndPfsSession;
                block_on_ready(node.handle_pfs_command(&peer, frame(), &end, &options)).unwrap();
            } else {
                // Requested: this node asks, and later ends it.
                block_on_ready(node.request_pfs(&peer, 60, &options)).unwrap();
                let response = OwnedMacCommand::PfsSessionResponse {
                    ephemeral_key: peer_ephemeral,
                    duration_minutes: 60,
                };
                let opened =
                    block_on_ready(node.handle_pfs_command(&peer, frame(), &response, &options));
                assert!(opened.unwrap().is_some());
                assert_eq!(mac.state.borrow().peers.len(), registered + 1);
                block_on_ready(node.end_pfs(&peer, &options)).unwrap();
            }
            assert_eq!(mac.state.borrow().peers.len(), registered, "session {n}");
        }
        assert!(node.state().borrow().pfs.sessions().is_empty());
        assert_eq!(mac.state.borrow().removed_ephemerals.len(), 20);
    }

    /// A session holds its peer's long-term key while it lasts, so a peer
    /// forgotten as a contact meanwhile can still end it by hint; the key
    /// goes with the session.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn pfs_session_holds_its_peers_key_past_a_forgotten_contact() {
        let mac = FakeMac::new(vec![[7u8; 32]]);
        let node = test_node(mac.clone());
        let options = SendOptions::default();
        let peer = PublicKey([0x55; 32]);
        let registered = |mac: &FakeMac| mac.state.borrow().peers.iter().any(|(k, _)| *k == peer);
        block_on_ready(node.peer(peer)).unwrap();
        let request = OwnedMacCommand::PfsSessionRequest {
            ephemeral_key: PublicKey([0x44; 32]),
            duration_minutes: 60,
        };
        let opened = block_on_ready(node.handle_pfs_command(&peer, frame(), &request, &options));
        assert!(opened.unwrap().is_some());

        block_on_ready(node.remove_peer(&peer));
        assert!(registered(&mac));
        let end = OwnedMacCommand::EndPfsSession;
        block_on_ready(node.handle_pfs_command(&peer, frame(), &end, &options)).unwrap();
        assert!(node.state().borrow().pfs.sessions().is_empty());
        assert!(!registered(&mac));
    }

    /// A contact the application adds under a session's peer ephemeral key
    /// while the session lasts is still a contact once the session ends.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn pfs_session_end_keeps_a_contact_added_under_its_key() {
        let mac = FakeMac::new(vec![[7u8; 32]]);
        let node = test_node(mac.clone());
        let options = SendOptions::default();
        let peer = PublicKey([0x55; 32]);
        let peer_ephemeral = PublicKey([0x44; 32]);
        block_on_ready(node.peer(peer)).unwrap();
        let request = OwnedMacCommand::PfsSessionRequest {
            ephemeral_key: peer_ephemeral,
            duration_minutes: 60,
        };
        let opened = block_on_ready(node.handle_pfs_command(&peer, frame(), &request, &options));
        assert!(opened.unwrap().is_some());

        block_on_ready(node.peer(peer_ephemeral)).unwrap();
        let end = OwnedMacCommand::EndPfsSession;
        block_on_ready(node.handle_pfs_command(&peer, frame(), &end, &options)).unwrap();

        assert!(node.state().borrow().pfs.sessions().is_empty());
        assert!(
            mac.state
                .borrow()
                .peers
                .iter()
                .any(|(k, _)| *k == peer_ephemeral)
        );
        assert!(block_on_ready(node.remove_peer(&peer_ephemeral)));
        assert!(
            !mac.state
                .borrow()
                .peers
                .iter()
                .any(|(k, _)| *k == peer_ephemeral)
        );
    }

    /// Closing a contact exchange gives back only the slots it held: a
    /// contact it reached, whether added before or during the exchange,
    /// stays, and a stranger it reached goes.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn closing_a_meet_keeps_the_contacts_it_reached() {
        let mac = FakeMac::new(vec![[7u8; 32], [8u8; 32]]);
        let node = test_node(mac.clone());
        let before = PublicKey([0x41; 32]);
        let during = PublicKey([0x42; 32]);
        let stranger = PublicKey([0x43; 32]);
        block_on_ready(node.peer(before)).unwrap();

        block_on_ready(node.open_meet()).unwrap();
        for to in [&before, &during, &stranger] {
            block_on_ready(node.send_meet(Some(to), b"meet", false)).unwrap();
        }
        block_on_ready(node.peer(during)).unwrap();
        block_on_ready(node.close_meet());

        let peers: Vec<PublicKey> = mac.state.borrow().peers.iter().map(|(k, _)| *k).collect();
        assert_eq!(peers, vec![before, during]);
    }

    /// A session's last frame to a key it never reached, such as an End
    /// refusing a Request, registers that key without holding a slot for
    /// the session; one it already reached keeps its hold.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn a_last_meet_frame_holds_no_slot() {
        let mac = FakeMac::new(vec![[7u8; 32], [8u8; 32]]);
        let node = test_node(mac.clone());
        let stranger = PublicKey([0x44; 32]);
        let reached = PublicKey([0x45; 32]);

        block_on_ready(node.open_meet()).unwrap();
        block_on_ready(node.send_meet(Some(&stranger), b"end", true)).unwrap();
        block_on_ready(node.send_meet(Some(&reached), b"request", false)).unwrap();
        block_on_ready(node.send_meet(Some(&reached), b"end", true)).unwrap();

        let state = mac.state.borrow();
        assert!(state.peers.iter().any(|(key, _)| *key == stranger));
        assert!(!state.session_holds.contains(&stranger));
        assert!(state.session_holds.contains(&reached));
    }

    /// A Meet unicast reaches a session key only from a full source key:
    /// one naming its source by hint is dropped, even from a peer the
    /// session already reached.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn a_meet_from_a_hint_source_is_not_admitted() {
        let mac = FakeMac::new(vec![[7u8; 32], [8u8; 32]]);
        let mut host = crate::Host::new(mac.clone());
        let node = host.add_node(LocalIdentityId(1));
        block_on_ready(node.open_meet()).unwrap();
        let session = node.meet_identity().unwrap();
        let peer = PublicKey([0x61; 32]);
        block_on_ready(node.send_meet(Some(&peer), b"meet", false)).unwrap();
        let heard = Rc::new(RefCell::new(Vec::new()));
        let log = heard.clone();
        let _subscription = node.on_receive(move |packet| {
            log.borrow_mut().push(packet.has_full_source());
            true
        });
        let meet: &'static [u8] = &[umsh_core::PayloadType::Meet as u8, 1, 2, 3];

        for full_source in [false, true] {
            mac.script(
                session,
                MacEventRef::Received(test_unicast_packet_sourced(
                    peer,
                    meet,
                    umsh_mac::RxMetadata::default(),
                    full_source,
                )),
            );
            block_on_ready(host.step()).unwrap();
        }

        assert_eq!(heard.borrow().as_slice(), &[true]);

        // A Hello names its source in full as well.
        heard.borrow_mut().clear();
        let identity = LocalIdentityId(1);
        for full_source in [false, true] {
            mac.script(
                identity,
                MacEventRef::Received(test_packet_sourced(
                    umsh_core::PacketType::Broadcast,
                    peer,
                    meet,
                    umsh_mac::RxMetadata::default(),
                    full_source,
                )),
            );
            block_on_ready(host.step()).unwrap();
        }
        assert_eq!(heard.borrow().as_slice(), &[true]);
    }

    /// A closed exchange keeps its session key while a frame sent under it
    /// awaits its acknowledgment, so the last End or Identity keeps its
    /// power and its acknowledgment, and erases it once none does. The next
    /// exchange opens meanwhile, and is not held up by it.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn a_closed_meet_keeps_its_key_until_its_last_frame_settles() {
        let mac = FakeMac::new(vec![[7u8; 32], [8u8; 32], [9u8; 32], [10u8; 32]]);
        let mut host = crate::Host::new(mac.clone());
        let node = host.add_node(LocalIdentityId(1));
        let peer = PublicKey([0x61; 32]);
        block_on_ready(node.open_meet()).unwrap();
        let session = node.meet_identity().unwrap();
        block_on_ready(node.send_meet(Some(&peer), b"end", false)).unwrap();
        mac.state.borrow_mut().in_flight.push(session);

        block_on_ready(node.close_meet());
        assert_eq!(node.meet_identity(), None);
        assert!(mac.state.borrow().removed_ephemerals.is_empty());
        assert!(mac.state.borrow().session_holds.contains(&peer));

        // Only one key fits: the retiring one gives way to the next.
        mac.state.borrow_mut().meet_room = Some(1);
        block_on_ready(node.open_meet()).unwrap();
        let next = node.meet_identity().unwrap();
        assert_ne!(next, session);
        assert_eq!(mac.state.borrow().removed_ephemerals, vec![session]);
        assert!(!mac.state.borrow().session_holds.contains(&peer));

        // Retiring normally: erased on the cycle after its last ack.
        block_on_ready(node.send_meet(Some(&peer), b"identity", false)).unwrap();
        mac.state.borrow_mut().in_flight.push(next);
        block_on_ready(node.close_meet());
        mac.script(next, ack_of(peer, 42, 1_100));
        block_on_ready(host.step()).unwrap();
        assert_eq!(mac.state.borrow().removed_ephemerals, vec![session]);

        mac.state.borrow_mut().in_flight.clear();
        mac.script(next, ack_of(peer, 42, 1_200));
        block_on_ready(host.step()).unwrap();
        assert_eq!(mac.state.borrow().removed_ephemerals, vec![session, next]);
        assert!(!mac.state.borrow().session_holds.contains(&peer));
    }

    #[cfg(feature = "software-crypto")]
    #[test]
    fn pfs_request_naming_a_registered_peer_is_refused() {
        let mac = FakeMac::new(vec![[7u8; 32]]);
        let node = test_node(mac.clone());
        let options = SendOptions::default();
        let contact = PublicKey([0x42; 32]);
        let mallory = PublicKey([0x66; 32]);
        block_on_ready(node.peer(contact)).unwrap();
        block_on_ready(node.peer(mallory)).unwrap();

        let request = OwnedMacCommand::PfsSessionRequest {
            ephemeral_key: contact,
            duration_minutes: 60,
        };
        let answered =
            block_on_ready(node.handle_pfs_command(&mallory, frame(), &request, &options));

        assert!(answered.unwrap().is_none());
        assert!(mac.take_unicasts().is_empty());
        assert!(node.state().borrow().pfs.sessions().is_empty());
        assert!(mac.state.borrow().peers.iter().any(|(k, _)| *k == contact));
        assert_eq!(node.pfs_refused_ephemeral_keys(), 1);
    }

    #[cfg(feature = "software-crypto")]
    #[test]
    fn pfs_request_naming_this_node_is_refused() {
        let mac = FakeMac::new(vec![[7u8; 32]]);
        let node = test_node(mac.clone());
        let options = SendOptions::default();
        let own = PublicKey([0x11; 32]);
        let peer = PublicKey([0x55; 32]);
        mac.set_own_key(own);
        block_on_ready(node.peer(peer)).unwrap();

        let request = OwnedMacCommand::PfsSessionRequest {
            ephemeral_key: own,
            duration_minutes: 60,
        };
        let answered = block_on_ready(node.handle_pfs_command(&peer, frame(), &request, &options));

        assert!(answered.unwrap().is_none());
        assert!(mac.take_unicasts().is_empty());
        assert_eq!(mac.state.borrow().peers.len(), 1);
        assert_eq!(node.pfs_refused_ephemeral_keys(), 1);
    }

    /// A response this node no longer wants, holding no session with its
    /// sender, is answered with an End so that the sender drops its half:
    /// one nobody asked for, as after a reboot, or one that arrived after
    /// the request timed out. A repeat of the response that opened the
    /// session held, or any response while one is held, is dropped.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn pfs_late_response_is_answered_with_an_end() {
        let mac = FakeMac::new(vec![[7u8; 32], [8u8; 32]]);
        let node = test_node(mac.clone());
        let peer = PublicKey([0x55; 32]);
        let options = SendOptions::default();
        let response = |key: u8| OwnedMacCommand::PfsSessionResponse {
            ephemeral_key: PublicKey([key; 32]),
            duration_minutes: 60,
        };
        let ended_with = |mac: &FakeMac| {
            let sent = mac.take_unicasts();
            assert_eq!(sent.len(), 1);
            assert_eq!((sent[0].from, sent[0].to), (LocalIdentityId(1), peer));
            assert_eq!(
                parse_owned_mac_command(&sent[0].payload),
                OwnedMacCommand::EndPfsSession
            );
            // An answer, so acknowledging it earns no standing.
            assert!(sent[0].options.reply);
        };

        // Nothing was asked of this peer.
        let answered =
            block_on_ready(node.handle_pfs_command(&peer, frame(), &response(0x44), &options));
        assert!(answered.unwrap().is_none());
        ended_with(&mac);
        // An End for no session is not answered.
        let end = OwnedMacCommand::EndPfsSession;
        let ended = block_on_ready(node.handle_pfs_command(&peer, frame(), &end, &options));
        assert!(ended.unwrap().is_none());
        assert!(mac.take_unicasts().is_empty());

        // The request gave up before its response came.
        block_on_ready(node.request_pfs(&peer, 60, &options)).unwrap();
        mac.take_unicasts();
        assert_eq!(node.expire_pfs_requests(u64::MAX), vec![peer]);
        let late =
            block_on_ready(node.handle_pfs_command(&peer, frame(), &response(0x45), &options));
        assert!(late.unwrap().is_none());
        ended_with(&mac);
        assert_eq!(node.pfs_unwanted_responses(), 2);

        // A repeat of the response that opened a session, and one older.
        block_on_ready(node.request_pfs(&peer, 60, &options)).unwrap();
        mac.take_unicasts();
        let opened =
            block_on_ready(node.handle_pfs_command(&peer, frame(), &response(0x46), &options));
        assert!(opened.unwrap().is_some());
        let local = node.pfs_local_keys();
        for key in [0x46, 0x45] {
            let repeat =
                block_on_ready(node.handle_pfs_command(&peer, frame(), &response(key), &options));
            assert!(repeat.unwrap().is_none());
        }
        assert!(mac.take_unicasts().is_empty());
        assert_eq!(node.pfs_local_keys(), local);
        assert_eq!(node.pfs_unwanted_responses(), 2);
        assert_eq!(node.pfs_refused_ephemeral_keys(), 0);
    }

    /// A request for a new session leaves the one already established
    /// usable: it goes on carrying traffic while the request waits, and
    /// survives the request going unanswered. Only the response that
    /// establishes the new one replaces it.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn pfs_request_keeps_the_established_session_until_answered() {
        let mac = FakeMac::new(vec![[7u8; 32], [8u8; 32], [9u8; 32]]);
        let node = test_node(mac.clone());
        let peer = PublicKey([0x55; 32]);
        let options = SendOptions::default();
        let response = |key: u8| OwnedMacCommand::PfsSessionResponse {
            ephemeral_key: PublicKey([key; 32]),
            duration_minutes: 60,
        };
        let route = |node: &crate::node::LocalNode<FakeMac>| {
            let now_ms = mac.state.borrow().now_ms;
            node.state().borrow().pfs.active_route(&peer, now_ms)
        };

        block_on_ready(node.request_pfs(&peer, 60, &options)).unwrap();
        block_on_ready(node.handle_pfs_command(&peer, frame(), &response(0x44), &options)).unwrap();
        let established = route(&node).unwrap();
        assert_eq!(established.1, PublicKey([0x44; 32]));

        // Asked again, and never answered.
        block_on_ready(node.request_pfs(&peer, 60, &options)).unwrap();
        assert_eq!(route(&node), Some(established));
        assert!(matches!(
            block_on_ready(node.pfs_status(&peer)).unwrap(),
            crate::node::PfsStatus::Active { .. }
        ));
        assert_eq!(node.expire_pfs_requests(u64::MAX), vec![peer]);
        assert_eq!(route(&node), Some(established));
        assert!(mac.state.borrow().removed_ephemerals.is_empty());

        // Asked again, and answered: the new session takes the old one's place.
        block_on_ready(node.request_pfs(&peer, 60, &options)).unwrap();
        block_on_ready(node.handle_pfs_command(&peer, frame(), &response(0x45), &options)).unwrap();
        assert_eq!(route(&node).unwrap().1, PublicKey([0x45; 32]));
        assert_eq!(node.state().borrow().pfs.sessions().len(), 1);
        assert_eq!(mac.state.borrow().removed_ephemerals, vec![established.0]);
    }

    /// Two peers that ask each other for a session at once hold one: the
    /// request under the lower ephemeral key stands, its sender ignores the
    /// other, and the other's sender answers it.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn pfs_crossed_requests_open_one_session() {
        use crate::node::PfsLifecycle;
        use crate::pfs::PfsState;

        let alice_key = PublicKey([0xA1; 32]);
        let bob_key = PublicKey([0xB2; 32]);
        let alice_mac = FakeMac::new(vec![[7u8; 32], [8u8; 32]]);
        let bob_mac = FakeMac::new(vec![[9u8; 32], [10u8; 32]]);
        let alice = test_node(alice_mac.clone());
        let bob = test_node(bob_mac.clone());
        let options = SendOptions::default();
        block_on_ready(alice.peer(bob_key)).unwrap();
        block_on_ready(bob.peer(alice_key)).unwrap();

        block_on_ready(alice.request_pfs(&bob_key, 60, &options)).unwrap();
        block_on_ready(bob.request_pfs(&alice_key, 60, &options)).unwrap();
        let alices = parse_owned_mac_command(&alice_mac.take_unicasts()[0].payload);
        let bobs = parse_owned_mac_command(&bob_mac.take_unicasts()[0].payload);
        block_on_ready(bob.handle_pfs_command(&alice_key, frame(), &alices, &options)).unwrap();
        block_on_ready(alice.handle_pfs_command(&bob_key, frame(), &bobs, &options)).unwrap();

        // One of them answered.
        let (alice_sent, bob_sent) = (alice_mac.take_unicasts(), bob_mac.take_unicasts());
        assert_eq!(alice_sent.len() + bob_sent.len(), 1);
        let (winner, winner_key, winner_request, loser, loser_key, loser_request, response) =
            if bob_sent.is_empty() {
                (
                    &bob,
                    bob_key,
                    &bobs,
                    &alice,
                    alice_key,
                    &alices,
                    &alice_sent[0],
                )
            } else {
                (
                    &alice,
                    alice_key,
                    &alices,
                    &bob,
                    bob_key,
                    &bobs,
                    &bob_sent[0],
                )
            };
        let request_key = |request: &OwnedMacCommand| match request {
            OwnedMacCommand::PfsSessionRequest { ephemeral_key, .. } => *ephemeral_key,
            other => panic!("expected a request, got {other:?}"),
        };
        assert!(request_key(winner_request).0 < request_key(loser_request).0);
        assert_eq!(winner.pfs_crossed_requests(), 1);
        assert_eq!(loser.pfs_crossed_requests(), 0);

        let established = block_on_ready(winner.handle_pfs_command(
            &loser_key,
            frame(),
            &parse_owned_mac_command(&response.payload),
            &options,
        ));
        assert_eq!(
            established.unwrap(),
            Some(PfsLifecycle::Established(loser_key))
        );

        // Each holds one session, made of the other's halves.
        let held = |node: &crate::node::LocalNode<FakeMac>| {
            let state = node.state().borrow();
            let sessions = state.pfs.sessions();
            assert_eq!(sessions.len(), 1);
            let session = &sessions[0];
            (
                session.local_ephemeral,
                session.peer_ephemeral,
                session.state,
            )
        };
        let (winner_local, winner_peer, winner_state) = held(winner);
        let (loser_local, loser_peer, loser_state) = held(loser);
        assert_eq!(winner_local, request_key(winner_request));
        assert_eq!((winner_peer, loser_peer), (loser_local, winner_local));
        assert_eq!(
            (winner_state, loser_state),
            (PfsState::Active, PfsState::Answered)
        );
        // Neither is left with a request to time out.
        assert!(winner.expire_pfs_requests(u64::MAX).is_empty());
        assert!(loser.expire_pfs_requests(u64::MAX).is_empty());

        // The winner's first frame under the session confirms it.
        assert_eq!(
            loser.note_pfs_frame(LocalIdentityId(10), &winner_local),
            Some(winner_key)
        );
        assert_eq!(held(loser).2, PfsState::Active);
    }

    /// A responder sends nothing under the session it answered until the
    /// peer's first frame there shows the response arrived. While the
    /// response may be lost, what it sends goes under the long-term keys.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn pfs_answered_session_waits_for_the_peers_first_frame() {
        use crate::Transport;

        let mac = FakeMac::new(vec![[7u8; 32]]);
        let mut host = crate::Host::new(mac.clone());
        let node = host.add_node(LocalIdentityId(1));
        let peer = PublicKey([0x55; 32]);
        let peer_ephemeral = PublicKey([0x44; 32]);
        let options = SendOptions::default();
        let established = Rc::new(RefCell::new(Vec::new()));
        let log = established.clone();
        let _subscription = node.on_pfs_established(move |peer| log.borrow_mut().push(peer));
        block_on_ready(node.peer(peer)).unwrap();
        let request = OwnedMacCommand::PfsSessionRequest {
            ephemeral_key: peer_ephemeral,
            duration_minutes: 60,
        };
        let answered = block_on_ready(node.handle_pfs_command(&peer, frame(), &request, &options));
        assert!(answered.unwrap().is_some());
        mac.take_unicasts();

        let payload = encode_text_payload("on my way");
        let sent_from = |mac: &FakeMac| {
            block_on_ready(node.send(&peer, &payload, &options)).unwrap();
            let sent = mac.take_unicasts().pop().unwrap();
            (sent.from, sent.to)
        };
        assert!(matches!(
            block_on_ready(node.pfs_status(&peer)).unwrap(),
            crate::PfsStatus::Requested
        ));
        assert!(matches!(
            block_on_ready(node.send_with_secrecy(&peer, &payload, &options, true)),
            Err(crate::NodeError::PfsSessionMissing)
        ));
        assert_eq!(sent_from(&mac), (LocalIdentityId(1), peer));

        // A frame from anyone else under the session's identity shows nothing.
        mac.script(LocalIdentityId(10), session_frame(PublicKey([0x66; 32])));
        block_on_ready(host.step()).unwrap();
        assert!(established.borrow().is_empty());

        mac.script(LocalIdentityId(10), session_frame(peer_ephemeral));
        block_on_ready(host.step()).unwrap();
        assert_eq!(established.borrow().as_slice(), &[peer]);
        assert!(matches!(
            block_on_ready(node.pfs_status(&peer)).unwrap(),
            crate::PfsStatus::Active { .. }
        ));
        assert_eq!(sent_from(&mac), (LocalIdentityId(10), peer_ephemeral));
    }

    /// The acknowledgment of the response a responder sent shows it
    /// arrived, as the peer's first frame under the session would: the
    /// session is established, and what the responder sends goes under it.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn pfs_answered_session_is_confirmed_by_the_responses_ack() {
        let mac = FakeMac::new(vec![[7u8; 32]]);
        let mut host = crate::Host::new(mac.clone());
        let node = host.add_node(LocalIdentityId(1));
        let peer = PublicKey([0x55; 32]);
        let peer_ephemeral = PublicKey([0x44; 32]);
        let options = SendOptions::default();
        let established = Rc::new(RefCell::new(Vec::new()));
        let log = established.clone();
        let _subscription = node.on_pfs_established(move |peer| log.borrow_mut().push(peer));
        block_on_ready(node.peer(peer)).unwrap();
        let request = OwnedMacCommand::PfsSessionRequest {
            ephemeral_key: peer_ephemeral,
            duration_minutes: 60,
        };
        block_on_ready(node.handle_pfs_command(&peer, frame(), &request, &options)).unwrap();
        mac.take_unicasts();

        // Another send's acknowledgment shows nothing.
        let ack = |receipt| MacEventRef::AckReceived {
            peer,
            receipt: SendReceipt(receipt),
            route_retry: 0,
            flooded: false,
            rx: Default::default(),
            hop_count: None,
            trace: None,
            report: None,
        };
        mac.script(LocalIdentityId(1), ack(41));
        block_on_ready(host.step()).unwrap();
        assert!(established.borrow().is_empty());

        // The fake MAC gives every send receipt 42.
        mac.script(LocalIdentityId(1), ack(42));
        block_on_ready(host.step()).unwrap();
        assert_eq!(established.borrow().as_slice(), &[peer]);
        assert!(matches!(
            block_on_ready(node.pfs_status(&peer)).unwrap(),
            crate::PfsStatus::Active { .. }
        ));
        let payload = encode_text_payload("on my way");
        block_on_ready(node.send_with_secrecy(&peer, &payload, &options, true)).unwrap();
        let sent = mac.take_unicasts().pop().unwrap();
        assert_eq!((sent.from, sent.to), (LocalIdentityId(10), peer_ephemeral));
    }

    /// Three acknowledged sends in a row under a session that go
    /// undelivered end it, and the peer is told under the long-term keys.
    /// One delivered in between starts the count again.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn pfs_session_ends_after_three_undelivered_sends() {
        let mac = FakeMac::new(vec![[7u8; 32]]);
        let mut host = crate::Host::new(mac.clone());
        let node = host.add_node(LocalIdentityId(1));
        let peer = PublicKey([0x55; 32]);
        let peer_ephemeral = PublicKey([0x44; 32]);
        let options = SendOptions::default();
        let ended = Rc::new(RefCell::new(Vec::new()));
        let log = ended.clone();
        let _subscription = node.on_pfs_ended(move |peer, _| log.borrow_mut().push(peer));
        block_on_ready(node.request_pfs(&peer, 60, &options)).unwrap();
        let response = OwnedMacCommand::PfsSessionResponse {
            ephemeral_key: peer_ephemeral,
            duration_minutes: 60,
        };
        block_on_ready(node.handle_pfs_command(&peer, frame(), &response, &options)).unwrap();
        mac.take_unicasts();
        let local_ephemeral = node.pfs_local_keys()[0];

        let session = LocalIdentityId(10);
        let undelivered = |sends: usize| {
            for _ in 0..sends {
                let timeout = MacEventRef::AckTimeout {
                    peer: peer_ephemeral,
                    receipt: SendReceipt(42),
                };
                mac.script(session, timeout);
            }
        };
        undelivered(2);
        let delivered = MacEventRef::AckReceived {
            peer: peer_ephemeral,
            receipt: SendReceipt(43),
            route_retry: 0,
            flooded: false,
            rx: Default::default(),
            hop_count: None,
            trace: None,
            report: None,
        };
        mac.script(session, delivered);
        undelivered(2);
        block_on_ready(host.step()).unwrap();
        assert!(matches!(
            block_on_ready(node.pfs_status(&peer)).unwrap(),
            crate::PfsStatus::Active { .. }
        ));
        assert!(mac.take_unicasts().is_empty());

        undelivered(1);
        block_on_ready(host.step()).unwrap();
        assert!(matches!(
            block_on_ready(node.pfs_status(&peer)).unwrap(),
            crate::PfsStatus::Inactive
        ));
        assert_eq!(ended.borrow().as_slice(), &[peer]);
        assert_eq!(node.pfs_undelivered_sessions(), 1);
        assert_eq!(mac.state.borrow().removed_ephemerals, vec![session]);
        let sent = mac.take_unicasts();
        assert_eq!(sent.len(), 1);
        assert_eq!((sent[0].from, sent[0].to), (LocalIdentityId(1), peer));
        assert_eq!(
            parse_owned_mac_command(&sent[0].payload),
            OwnedMacCommand::EndPfsSession
        );
        // The peer may still hold its half: the session is retired until
        // the End is acknowledged.
        assert!(sent[0].options.ack_requested);
        assert_eq!(
            mac.state.borrow().retired,
            [(LocalIdentityId(1), local_ephemeral, peer_ephemeral)]
        );
    }

    /// An active session with `peer`, which asked for it under
    /// `peer_ephemeral`, on a fresh node; returns the node and this node's
    /// ephemeral address.
    #[cfg(feature = "software-crypto")]
    fn answered_session(
        mac: &FakeMac,
        peer: PublicKey,
        peer_ephemeral: PublicKey,
    ) -> (crate::node::LocalNode<FakeMac>, PublicKey) {
        let node = test_node(mac.clone());
        let options = SendOptions::default();
        block_on_ready(node.peer(peer)).unwrap();
        let request = OwnedMacCommand::PfsSessionRequest {
            ephemeral_key: peer_ephemeral,
            duration_minutes: 60,
        };
        block_on_ready(node.handle_pfs_command(&peer, frame(), &request, &options)).unwrap();
        mac.take_unicasts();
        let local_ephemeral = node.pfs_local_keys()[0];
        (node, local_ephemeral)
    }

    /// A session this node ends is retired: its keys are gone, but its
    /// address is still recognized and it is kept, in the records too,
    /// until the peer acknowledges the End.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn pfs_session_ended_here_is_retired_until_acknowledged() {
        let mac = FakeMac::new(vec![[7u8; 32]]);
        let peer = PublicKey([0x55; 32]);
        let peer_ephemeral = PublicKey([0x44; 32]);
        let (node, local_ephemeral) = answered_session(&mac, peer, peer_ephemeral);

        block_on_ready(node.end_pfs(&peer, &SendOptions::default())).unwrap();
        let sent = mac.take_unicasts();
        assert_eq!(sent.len(), 1);
        assert_eq!((sent[0].from, sent[0].to), (LocalIdentityId(1), peer));
        assert_eq!(
            parse_owned_mac_command(&sent[0].payload),
            OwnedMacCommand::EndPfsSession
        );
        assert!(sent[0].options.ack_requested);
        assert!(node.pfs_local_keys().is_empty());
        assert_eq!(
            mac.state.borrow().retired,
            [(LocalIdentityId(1), local_ephemeral, peer_ephemeral)]
        );
        let view = block_on_ready(node.pfs_view(&peer));
        assert_eq!(view.phase, crate::PfsPhase::None);
        assert!(view.retired.is_some());
        let records = block_on_ready(node.pfs_session_records(None));
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].local_ephemeral, local_ephemeral);

        let token = SendToken::new(LocalIdentityId(1), SendReceipt(42));
        node.settle_pfs_close(token, true);
        assert_eq!(block_on_ready(node.settle_retired_pfs()), [peer]);
        assert!(mac.state.borrow().retired.is_empty());
        assert!(block_on_ready(node.pfs_view(&peer)).retired.is_none());
        assert!(block_on_ready(node.pfs_session_records(None)).is_empty());
    }

    /// An End this node sent that goes unacknowledged leaves the session
    /// retired, and the peer's next traffic under it sends the End again.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn pfs_unacknowledged_end_is_sent_again_on_the_peers_traffic() {
        let mac = FakeMac::new(vec![[7u8; 32]]);
        let peer = PublicKey([0x55; 32]);
        let peer_ephemeral = PublicKey([0x44; 32]);
        let (node, local_ephemeral) = answered_session(&mac, peer, peer_ephemeral);
        let options = SendOptions::default();

        block_on_ready(node.end_pfs(&peer, &options)).unwrap();
        assert_eq!(mac.take_unicasts().len(), 1);
        let token = SendToken::new(LocalIdentityId(1), SendReceipt(42));
        node.settle_pfs_close(token, false);
        assert!(block_on_ready(node.settle_retired_pfs()).is_empty());
        let view = block_on_ready(node.pfs_view(&peer));
        assert!(view.retired.is_some());

        block_on_ready(node.close_retired_pfs(&local_ephemeral, &options));
        let sent = mac.take_unicasts();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].to, peer);
        assert_eq!(
            parse_owned_mac_command(&sent[0].payload),
            OwnedMacCommand::EndPfsSession
        );
    }

    /// The peer's own End clears a session this node ended and retired.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn pfs_end_from_the_peer_clears_a_session_ended_here() {
        let mac = FakeMac::new(vec![[7u8; 32]]);
        let peer = PublicKey([0x55; 32]);
        let peer_ephemeral = PublicKey([0x44; 32]);
        let (node, _) = answered_session(&mac, peer, peer_ephemeral);
        let options = SendOptions::default();

        block_on_ready(node.end_pfs(&peer, &options)).unwrap();
        mac.take_unicasts();
        block_on_ready(node.handle_pfs_command(
            &peer,
            frame(),
            &OwnedMacCommand::EndPfsSession,
            &options,
        ))
        .unwrap();
        assert!(mac.state.borrow().retired.is_empty());
        assert!(block_on_ready(node.pfs_view(&peer)).retired.is_none());
        assert!(block_on_ready(node.pfs_session_records(None)).is_empty());
    }

    /// A peer that rebooted holds no session, and its End under the
    /// long-term keys clears the stale one held with it, whichever side
    /// asked for it.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn pfs_end_from_a_rebooted_peer_clears_a_stale_session() {
        use crate::node::PfsLifecycle;

        for asked in [true, false] {
            let mac = FakeMac::new(vec![[7u8; 32]]);
            let node = test_node(mac.clone());
            let peer = PublicKey([0x55; 32]);
            let peer_ephemeral = PublicKey([0x44; 32]);
            let options = SendOptions::default();
            block_on_ready(node.peer(peer)).unwrap();
            let handshake = if asked {
                block_on_ready(node.request_pfs(&peer, 60, &options)).unwrap();
                OwnedMacCommand::PfsSessionResponse {
                    ephemeral_key: peer_ephemeral,
                    duration_minutes: 60,
                }
            } else {
                OwnedMacCommand::PfsSessionRequest {
                    ephemeral_key: peer_ephemeral,
                    duration_minutes: 60,
                }
            };
            block_on_ready(node.handle_pfs_command(&peer, frame(), &handshake, &options)).unwrap();
            assert_eq!(node.pfs_local_keys().len(), 1);

            // Sent after the reboot, under a counter past the handshake's.
            let end = OwnedMacCommand::EndPfsSession;
            let ended = block_on_ready(node.handle_pfs_command(&peer, frame(), &end, &options));
            assert_eq!(
                ended.unwrap(),
                Some(PfsLifecycle::Ended(
                    peer,
                    crate::node::PfsEndReason::EndedByPeer
                )),
                "asked {asked}"
            );
            assert!(node.state().borrow().pfs.sessions().is_empty());
            assert_eq!(
                mac.state.borrow().removed_ephemerals,
                vec![LocalIdentityId(10)]
            );
            assert_eq!(node.pfs_stale_ends(), 0);
        }
    }

    /// An End under the session's own keys ends that session.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn pfs_end_under_the_session_keys_ends_it() {
        use crate::node::PfsLifecycle;

        let mac = FakeMac::new(vec![[7u8; 32]]);
        let node = test_node(mac.clone());
        let peer = PublicKey([0x55; 32]);
        let peer_ephemeral = PublicKey([0x44; 32]);
        let options = SendOptions::default();
        block_on_ready(node.request_pfs(&peer, 60, &options)).unwrap();
        let response = OwnedMacCommand::PfsSessionResponse {
            ephemeral_key: peer_ephemeral,
            duration_minutes: 60,
        };
        block_on_ready(node.handle_pfs_command(&peer, frame(), &response, &options)).unwrap();

        let end = OwnedMacCommand::EndPfsSession;
        let carriage = crate::pfs::Carriage::default();
        let ended =
            block_on_ready(node.handle_pfs_command(&peer_ephemeral, carriage, &end, &options));
        assert_eq!(
            ended.unwrap(),
            Some(PfsLifecycle::Ended(
                peer,
                crate::node::PfsEndReason::EndedByPeer
            ))
        );
        assert!(node.state().borrow().pfs.sessions().is_empty());
    }

    /// An End is about the session held when it was sent. One delayed or
    /// replayed past a newer session's handshake ends nothing, and neither
    /// does one that reaches a request still waiting for its response.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn pfs_old_end_does_not_end_a_newer_session() {
        use crate::node::PfsLifecycle;

        let mac = FakeMac::new(vec![[7u8; 32], [8u8; 32]]);
        let node = test_node(mac.clone());
        let peer = PublicKey([0x55; 32]);
        let options = SendOptions::default();
        let end = OwnedMacCommand::EndPfsSession;
        block_on_ready(node.peer(peer)).unwrap();

        // An End from before the request reaches it while it waits, and
        // again once the response has come.
        block_on_ready(node.request_pfs(&peer, 60, &options)).unwrap();
        let stray = frame();
        let ended = block_on_ready(node.handle_pfs_command(&peer, stray, &end, &options));
        assert!(ended.unwrap().is_none());
        let response = OwnedMacCommand::PfsSessionResponse {
            ephemeral_key: PublicKey([0x44; 32]),
            duration_minutes: 60,
        };
        block_on_ready(node.handle_pfs_command(&peer, frame(), &response, &options)).unwrap();
        let ended = block_on_ready(node.handle_pfs_command(&peer, stray, &end, &options));
        assert!(ended.unwrap().is_none());
        assert_eq!(node.pfs_local_keys().len(), 1);

        // The peer ends that session, then asks for another.
        let first_end = frame();
        let ended = block_on_ready(node.handle_pfs_command(&peer, first_end, &end, &options));
        assert_eq!(
            ended.unwrap(),
            Some(PfsLifecycle::Ended(
                peer,
                crate::node::PfsEndReason::EndedByPeer
            ))
        );
        let request = OwnedMacCommand::PfsSessionRequest {
            ephemeral_key: PublicKey([0x45; 32]),
            duration_minutes: 60,
        };
        block_on_ready(node.handle_pfs_command(&peer, frame(), &request, &options)).unwrap();
        let second = node.pfs_local_keys();
        assert_eq!(second.len(), 1);

        // The first End again, as a replay or a late copy, and one whose
        // counter is unknown.
        for carriage in [first_end, crate::pfs::Carriage::default()] {
            let ended = block_on_ready(node.handle_pfs_command(&peer, carriage, &end, &options));
            assert!(ended.unwrap().is_none());
        }
        assert_eq!(node.pfs_local_keys(), second);
        assert_eq!(node.pfs_stale_ends(), 4);

        let ended = block_on_ready(node.handle_pfs_command(&peer, frame(), &end, &options));
        assert_eq!(
            ended.unwrap(),
            Some(PfsLifecycle::Ended(
                peer,
                crate::node::PfsEndReason::EndedByPeer
            ))
        );
    }

    #[cfg(feature = "software-crypto")]
    #[test]
    fn pfs_unsent_response_leaves_nothing_behind() {
        let mac = FakeMac::new(vec![[7u8; 32], [8u8; 32]]);
        let node = test_node(mac.clone());
        let peer = PublicKey([0x55; 32]);
        let options = SendOptions::default();
        block_on_ready(node.peer(peer)).unwrap();

        mac.state.borrow_mut().refuse_sends = true;
        let request = |key: u8| OwnedMacCommand::PfsSessionRequest {
            ephemeral_key: PublicKey([key; 32]),
            duration_minutes: 60,
        };
        let failed =
            block_on_ready(node.handle_pfs_command(&peer, frame(), &request(0x44), &options));
        assert!(failed.is_err());

        assert!(node.state().borrow().pfs.sessions().is_empty());
        assert_eq!(
            mac.state.borrow().removed_ephemerals,
            vec![LocalIdentityId(10)]
        );

        // Nothing was answered, so the peer's retry is not held to the
        // rate limit.
        mac.state.borrow_mut().refuse_sends = false;
        let retry =
            block_on_ready(node.handle_pfs_command(&peer, frame(), &request(0x45), &options));
        assert!(retry.unwrap().is_some());
        assert_eq!(node.pfs_rate_limited_requests(), 0);
    }

    #[cfg(feature = "software-crypto")]
    #[test]
    fn pfs_unsent_request_leaves_nothing_behind() {
        let mac = FakeMac::new(vec![[7u8; 32]]);
        let node = test_node(mac.clone());
        let peer = PublicKey([0x55; 32]);

        mac.state.borrow_mut().refuse_sends = true;
        assert!(block_on_ready(node.request_pfs(&peer, 60, &SendOptions::default())).is_err());

        assert!(node.state().borrow().pfs.sessions().is_empty());
    }

    /// How the next PFS command from a peer arrives in these tests: under
    /// a frame counter past every earlier one's, as a sender's counter runs.
    #[cfg(feature = "software-crypto")]
    fn frame() -> crate::pfs::Carriage {
        std::thread_local! {
            static COUNTER: core::cell::Cell<u32> = const { core::cell::Cell::new(100) };
        }
        let counter = COUNTER.with(|counter| {
            counter.set(counter.get() + 1);
            counter.get()
        });
        crate::pfs::Carriage {
            group: None,
            counter: Some(counter),
        }
    }

    /// A frame heard from `from` under some local identity.
    #[cfg(feature = "software-crypto")]
    fn session_frame(from: PublicKey) -> MacEventRef<'static> {
        let payload = encode_text_payload("under the session");
        MacEventRef::Received(test_unicast_packet(
            from,
            Box::leak(payload.into_boxed_slice()),
        ))
    }

    /// The next PFS command, as a group unicast on `group`.
    #[cfg(feature = "software-crypto")]
    fn on_group(group: GroupKey) -> crate::pfs::Carriage {
        crate::pfs::Carriage {
            group: Some(group),
            ..frame()
        }
    }

    #[cfg(feature = "software-crypto")]
    fn retired_record(lifetime_s: u32, expires_at: Option<u32>) -> PfsSessionRecord {
        PfsSessionRecord {
            peer: PublicKey([0x55; 32]),
            local_ephemeral: PublicKey([0x66; 32]),
            peer_ephemeral: PublicKey([0x77; 32]),
            expires_at,
            lifetime_s,
        }
    }

    /// A node that lost its session with `retired_record`'s peer to a
    /// reboot, counting how often its records change.
    #[cfg(feature = "software-crypto")]
    fn rebooted_node(
        mac: &FakeMac,
        record: PfsSessionRecord,
    ) -> (crate::node::LocalNode<FakeMac>, Rc<core::cell::Cell<u32>>) {
        let node = test_node(mac.clone());
        let changes = Rc::new(core::cell::Cell::new(0));
        let counted = changes.clone();
        core::mem::forget(node.on_pfs_records_changed(move || counted.set(counted.get() + 1)));
        block_on_ready(node.restore_pfs_session_records(&[record], None));
        (node, changes)
    }

    /// A full retired table gives up the retired session that ends
    /// soonest, the newcomer included, and counts each one given up.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn pfs_full_retired_table_gives_up_the_soonest_to_end() {
        let capacity = umsh_mac::DEFAULT_RETIRED;
        let record = |i: usize, lifetime_s: u32| PfsSessionRecord {
            peer: PublicKey([i as u8 + 1; 32]),
            local_ephemeral: PublicKey([0x80 + i as u8; 32]),
            peer_ephemeral: PublicKey([0xC0 + i as u8; 32]),
            expires_at: None,
            lifetime_s,
        };
        let mac = FakeMac::new(vec![]);
        let node = test_node(mac.clone());
        let kept: Vec<_> = (0..capacity)
            .map(|i| record(i, 1_000 + 10 * i as u32))
            .collect();
        block_on_ready(node.restore_pfs_session_records(&kept, None));
        assert_eq!(mac.state.borrow().retired.len(), capacity);
        assert_eq!(node.pfs_evicted_retired(), 0);

        // One that ends later than the soonest takes its place.
        let later = record(capacity, 5_000);
        block_on_ready(node.restore_pfs_session_records(&[later], None));
        let watched: Vec<_> = mac
            .state
            .borrow()
            .retired
            .iter()
            .map(|(_, address, _)| *address)
            .collect();
        assert_eq!(watched.len(), capacity);
        assert!(!watched.contains(&kept[0].local_ephemeral));
        assert!(watched.contains(&later.local_ephemeral));
        assert!(
            block_on_ready(node.pfs_view(&kept[0].peer))
                .retired
                .is_none()
        );
        assert_eq!(node.pfs_evicted_retired(), 1);

        // One that ends before all of them is the one given up.
        let sooner = record(capacity + 1, 1);
        block_on_ready(node.restore_pfs_session_records(&[sooner], None));
        let watched = mac.state.borrow().retired.clone();
        assert_eq!(watched.len(), capacity);
        assert!(
            !watched
                .iter()
                .any(|(_, address, _)| *address == sooner.local_ephemeral)
        );
        assert!(
            block_on_ready(node.pfs_view(&kept[1].peer))
                .retired
                .is_some()
        );
        assert_eq!(node.pfs_evicted_retired(), 2);
    }

    #[cfg(feature = "software-crypto")]
    #[test]
    fn pfs_record_encoding_round_trips() {
        let records = [
            retired_record(3_600, Some(1_800_000_000)),
            retired_record(60, None),
        ];
        let encoded = PfsSessionRecord::encode_all(&records);
        assert_eq!(encoded.len(), 2 * PfsSessionRecord::ENCODED_LEN);
        assert_eq!(PfsSessionRecord::decode_all(&encoded), records);

        let mut unknown = encoded.clone();
        unknown[0] = 0xEE;
        assert_eq!(PfsSessionRecord::decode_all(&unknown), records[1..]);
        assert_eq!(PfsSessionRecord::decode(&encoded[..10]), None);
    }

    #[cfg(feature = "software-crypto")]
    #[test]
    fn pfs_record_is_never_held_past_its_lifetime() {
        let record = retired_record(600, Some(10_000));
        assert_eq!(record.remaining_ms(Some(9_900)), 100_000);
        assert_eq!(record.remaining_ms(Some(10_000)), 0);
        // A clock that has gone backward does not stretch the session.
        assert_eq!(record.remaining_ms(Some(1_000)), 600_000);
        assert_eq!(record.remaining_ms(None), 600_000);
    }

    #[cfg(feature = "software-crypto")]
    #[test]
    fn pfs_records_name_active_sessions_only() {
        let mac = FakeMac::new(vec![[7u8; 32], [8u8; 32]]);
        let node = test_node(mac.clone());
        let options = SendOptions::default();

        block_on_ready(node.request_pfs(&PublicKey([0x11; 32]), 60, &options)).unwrap();
        assert!(block_on_ready(node.pfs_session_records(Some(5_000))).is_empty());

        let peer = PublicKey([0x55; 32]);
        block_on_ready(node.peer(peer)).unwrap();
        let request = OwnedMacCommand::PfsSessionRequest {
            ephemeral_key: PublicKey([0x44; 32]),
            duration_minutes: 60,
        };
        block_on_ready(node.handle_pfs_command(&peer, frame(), &request, &options)).unwrap();

        let records = block_on_ready(node.pfs_session_records(Some(5_000)));
        assert_eq!(
            records,
            [PfsSessionRecord {
                peer,
                local_ephemeral: node.pfs_local_keys()[0],
                peer_ephemeral: PublicKey([0x44; 32]),
                expires_at: Some(5_000 + 3_600),
                lifetime_s: 3_600,
            }]
        );
    }

    #[cfg(feature = "software-crypto")]
    #[test]
    fn pfs_retired_session_is_closed_from_the_long_term_address() {
        let mac = FakeMac::new(vec![]);
        let record = retired_record(3_600, None);
        let (node, changes) = rebooted_node(&mac, record);
        assert_eq!(
            mac.state.borrow().retired,
            [(
                LocalIdentityId(1),
                record.local_ephemeral,
                record.peer_ephemeral
            )]
        );
        assert_eq!(changes.get(), 1);
        let options = SendOptions::default().with_ack_requested(true);

        block_on_ready(node.close_retired_pfs(&record.local_ephemeral, &options));
        let sent = mac.take_unicasts();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].from, LocalIdentityId(1));
        assert_eq!(sent[0].to, record.peer);
        assert_eq!(
            parse_owned_mac_command(&sent[0].payload),
            OwnedMacCommand::EndPfsSession
        );

        // More stale traffic while the close is out sends nothing more.
        block_on_ready(node.close_retired_pfs(&record.local_ephemeral, &options));
        assert!(mac.take_unicasts().is_empty());

        node.settle_pfs_close(SendToken::new(LocalIdentityId(1), SendReceipt(42)), true);
        assert_eq!(block_on_ready(node.settle_retired_pfs()), [record.peer]);
        assert!(mac.state.borrow().retired.is_empty());
        assert!(block_on_ready(node.pfs_session_records(None)).is_empty());
        node.dispatch_pfs_records_changed();
        assert_eq!(changes.get(), 2);
    }

    /// A retired session holds its peer's key for its life without making
    /// the peer a contact: closing it sends to the peer, and the key goes
    /// with the retired session.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn pfs_retired_session_holds_its_peer_without_making_it_a_contact() {
        let mac = FakeMac::new(vec![]);
        let record = retired_record(3_600, None);
        let (node, _) = rebooted_node(&mac, record);
        let registered = |mac: &FakeMac| {
            mac.state
                .borrow()
                .peers
                .iter()
                .any(|(k, _)| *k == record.peer)
        };
        assert!(registered(&mac));

        let options = SendOptions::default();
        block_on_ready(node.close_retired_pfs(&record.local_ephemeral, &options));
        assert_eq!(mac.take_unicasts().len(), 1);
        assert!(!block_on_ready(mac.is_application_peer(&record.peer)));

        node.settle_pfs_close(SendToken::new(LocalIdentityId(1), SendReceipt(42)), true);
        assert_eq!(block_on_ready(node.settle_retired_pfs()), [record.peer]);
        assert!(!registered(&mac));
    }

    /// A response, the End a late response earns, and a retired session's
    /// close name this node by hint, whatever the options say: only a
    /// contact opens a session, and it holds this node's key.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn pfs_commands_name_this_node_by_hint() {
        use crate::node::LocalNodeState;
        let full = SendOptions::default().with_full_source();
        let peer = PublicKey([0x55; 32]);

        let mac = FakeMac::new(vec![[3u8; 32]]);
        let state = RefCell::new(LocalNodeState::new());
        block_on_ready(mac.add_peer(peer)).unwrap();
        block_on_ready(crate::pfs::accept_request(
            &state,
            &mac,
            LocalIdentityId(1),
            peer,
            PublicKey([0x44; 32]),
            60,
            frame(),
            &full,
        ))
        .unwrap();
        let response = mac.take_unicasts();
        assert!(matches!(
            parse_owned_mac_command(&response[0].payload),
            OwnedMacCommand::PfsSessionResponse { .. }
        ));
        assert!(!response[0].options.full_source);

        let mac = FakeMac::new(vec![[7u8; 32], [8u8; 32]]);
        let node = test_node(mac.clone());
        let late = OwnedMacCommand::PfsSessionResponse {
            ephemeral_key: PublicKey([0x44; 32]),
            duration_minutes: 60,
        };
        block_on_ready(node.handle_pfs_command(&peer, frame(), &late, &full)).unwrap();
        let end = mac.take_unicasts();
        assert_eq!(
            parse_owned_mac_command(&end[0].payload),
            OwnedMacCommand::EndPfsSession
        );
        assert!(!end[0].options.full_source);

        let mac = FakeMac::new(vec![]);
        let record = retired_record(3_600, None);
        let (node, _) = rebooted_node(&mac, record);
        block_on_ready(node.close_retired_pfs(&record.local_ephemeral, &full));
        let close = mac.take_unicasts();
        assert_eq!(close[0].to, record.peer);
        assert!(!close[0].options.full_source);
    }

    #[cfg(feature = "software-crypto")]
    #[test]
    fn pfs_retired_close_that_goes_unanswered_is_tried_again() {
        let mac = FakeMac::new(vec![]);
        let record = retired_record(3_600, None);
        let (node, _) = rebooted_node(&mac, record);
        let options = SendOptions::default().with_ack_requested(true);

        block_on_ready(node.close_retired_pfs(&record.local_ephemeral, &options));
        node.settle_pfs_close(SendToken::new(LocalIdentityId(1), SendReceipt(42)), false);
        assert!(block_on_ready(node.settle_retired_pfs()).is_empty());
        assert_eq!(mac.take_unicasts().len(), 1);

        block_on_ready(node.close_retired_pfs(&record.local_ephemeral, &options));
        assert_eq!(mac.take_unicasts().len(), 1);
    }

    #[cfg(feature = "software-crypto")]
    #[test]
    fn pfs_retired_session_gives_way_to_a_new_one() {
        let mac = FakeMac::new(vec![[7u8; 32]]);
        let record = retired_record(3_600, None);
        let (node, _) = rebooted_node(&mac, record);
        block_on_ready(node.peer(record.peer)).unwrap();
        let request = OwnedMacCommand::PfsSessionRequest {
            ephemeral_key: PublicKey([0x44; 32]),
            duration_minutes: 60,
        };

        block_on_ready(node.handle_pfs_command(
            &record.peer,
            frame(),
            &request,
            &SendOptions::default(),
        ))
        .unwrap();

        assert!(mac.state.borrow().retired.is_empty());
        let records = block_on_ready(node.pfs_session_records(None));
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].peer_ephemeral, PublicKey([0x44; 32]));
    }

    #[cfg(feature = "software-crypto")]
    #[test]
    fn pfs_retired_session_ends_when_the_peer_ends_it() {
        let mac = FakeMac::new(vec![]);
        let record = retired_record(3_600, None);
        let (node, _) = rebooted_node(&mac, record);

        let ended = block_on_ready(node.handle_pfs_command(
            &record.peer,
            frame(),
            &OwnedMacCommand::EndPfsSession,
            &SendOptions::default(),
        ))
        .unwrap();

        assert_eq!(
            ended,
            Some(crate::node::PfsLifecycle::Ended(
                record.peer,
                crate::node::PfsEndReason::Retired
            ))
        );
        assert!(mac.state.borrow().retired.is_empty());
        assert!(mac.take_unicasts().is_empty());
    }

    #[cfg(feature = "software-crypto")]
    #[test]
    fn pfs_view_reports_each_phase() {
        use crate::node::{PfsPhase, PfsView};
        let mac = FakeMac::new(vec![[7u8; 32], [8u8; 32]]);
        let node = test_node(mac.clone());
        let peer = PublicKey([0x55; 32]);
        let options = SendOptions::default();
        assert_eq!(block_on_ready(node.pfs_view(&peer)), PfsView::default());

        block_on_ready(node.request_pfs(&peer, 60, &options)).unwrap();
        assert_eq!(
            block_on_ready(node.pfs_view(&peer)).phase,
            PfsPhase::Requested
        );
        let response = OwnedMacCommand::PfsSessionResponse {
            ephemeral_key: PublicKey([0x44; 32]),
            duration_minutes: 60,
        };
        block_on_ready(node.handle_pfs_command(&peer, frame(), &response, &options)).unwrap();
        assert_eq!(
            block_on_ready(node.pfs_view(&peer)).phase,
            PfsPhase::Active {
                remaining_ms: 3_600_000,
                requested_here: true,
            }
        );

        // A peer's request, once answered, waits for the peer's word.
        let other = PublicKey([0x56; 32]);
        block_on_ready(node.peer(other)).unwrap();
        let request = OwnedMacCommand::PfsSessionRequest {
            ephemeral_key: PublicKey([0x45; 32]),
            duration_minutes: 30,
        };
        block_on_ready(node.handle_pfs_command(&other, frame(), &request, &options)).unwrap();
        assert_eq!(
            block_on_ready(node.pfs_view(&other)).phase,
            PfsPhase::Answered
        );
    }

    /// This node's own request replaces a retired session only once
    /// established: one that goes unanswered leaves it, and no End goes
    /// out under it meanwhile, since that would end the session asked for.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn pfs_retired_session_outlasts_a_request_that_fails() {
        let mac = FakeMac::new(vec![[7u8; 32]]);
        let record = retired_record(3_600, None);
        let (node, _) = rebooted_node(&mac, record);
        let options = SendOptions::default().with_ack_requested(true);

        block_on_ready(node.request_pfs(&record.peer, 60, &options)).unwrap();
        mac.take_unicasts();
        assert_eq!(mac.state.borrow().retired.len(), 1);

        block_on_ready(node.close_retired_pfs(&record.local_ephemeral, &options));
        assert!(mac.take_unicasts().is_empty());

        assert_eq!(node.expire_pfs_requests(u64::MAX), vec![record.peer]);
        assert_eq!(mac.state.borrow().retired.len(), 1);
        let retired = block_on_ready(node.pfs_view(&record.peer)).retired;
        assert!(retired.is_some());
    }

    #[cfg(feature = "software-crypto")]
    #[test]
    fn pfs_retired_session_gives_way_once_a_request_is_answered() {
        let mac = FakeMac::new(vec![[7u8; 32]]);
        let record = retired_record(3_600, None);
        let (node, _) = rebooted_node(&mac, record);
        let options = SendOptions::default();

        block_on_ready(node.request_pfs(&record.peer, 60, &options)).unwrap();
        assert_eq!(mac.state.borrow().retired.len(), 1);
        let response = OwnedMacCommand::PfsSessionResponse {
            ephemeral_key: PublicKey([0x44; 32]),
            duration_minutes: 60,
        };
        block_on_ready(node.handle_pfs_command(&record.peer, frame(), &response, &options))
            .unwrap();
        assert!(mac.state.borrow().retired.is_empty());
        assert_eq!(block_on_ready(node.pfs_view(&record.peer)).retired, None);
    }

    /// Ending a retired session asks the peer to end it, with an
    /// acknowledgment requested whatever the caller asked, and keeps it
    /// until that acknowledgment.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn pfs_ending_a_retired_session_waits_for_its_acknowledgment() {
        let mac = FakeMac::new(vec![]);
        let record = retired_record(3_600, None);
        let (node, _) = rebooted_node(&mac, record);

        block_on_ready(node.end_pfs(&record.peer, &SendOptions::default())).unwrap();
        let sent = mac.take_unicasts();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].to, record.peer);
        assert_eq!(
            parse_owned_mac_command(&sent[0].payload),
            OwnedMacCommand::EndPfsSession
        );
        assert_eq!(mac.state.borrow().retired.len(), 1);
        let retired = block_on_ready(node.pfs_view(&record.peer)).retired;
        assert!(retired.is_some());

        node.settle_pfs_close(SendToken::new(LocalIdentityId(1), SendReceipt(42)), true);
        assert_eq!(block_on_ready(node.settle_retired_pfs()), [record.peer]);
        assert!(mac.state.borrow().retired.is_empty());
    }

    #[cfg(feature = "software-crypto")]
    #[test]
    fn pfs_retired_session_goes_quietly_at_its_end() {
        let mac = FakeMac::new(vec![]);
        let node = test_node(mac.clone());
        block_on_ready(node.restore_pfs_session_records(
            &[
                retired_record(600, Some(10_000)),
                PfsSessionRecord {
                    peer: PublicKey([0x56; 32]),
                    local_ephemeral: PublicKey([0x67; 32]),
                    ..retired_record(600, None)
                },
            ],
            Some(9_990),
        ));
        assert_eq!(mac.state.borrow().retired.len(), 2);
        // The pump is asked round for the first of them to end.
        assert_eq!(node.next_deadline_ms(), Some(1_000 + 10_000));

        // Ten seconds on, the session whose end was known is over; the
        // other is held to the whole of what was left of it.
        mac.state.borrow_mut().now_ms += 10_000;
        assert!(block_on_ready(node.settle_retired_pfs()).is_empty());
        assert_eq!(
            mac.state.borrow().retired,
            [(
                LocalIdentityId(1),
                PublicKey([0x67; 32]),
                PublicKey([0x77; 32])
            )]
        );

        mac.state.borrow_mut().now_ms += 590_000;
        assert!(block_on_ready(node.settle_retired_pfs()).is_empty());
        assert!(mac.state.borrow().retired.is_empty());
    }

    #[cfg(feature = "software-crypto")]
    #[test]
    fn pfs_record_with_nothing_left_is_not_restored() {
        let mac = FakeMac::new(vec![]);
        let node = test_node(mac.clone());

        block_on_ready(
            node.restore_pfs_session_records(&[retired_record(600, Some(10_000))], Some(10_000)),
        );

        assert!(mac.state.borrow().retired.is_empty());
        assert!(block_on_ready(node.pfs_session_records(Some(10_000))).is_empty());
    }

    #[cfg(feature = "software-crypto")]
    fn encode_text_payload(text: &str) -> Vec<u8> {
        let message = OwnedTextMessage::basic(text);
        let mut body = [0u8; 512];
        let len = umsh_text::text_message::encode(&message.as_borrowed(), &mut body).unwrap();
        let mut payload = Vec::with_capacity(len + 1);
        payload.push(umsh_core::PayloadType::TextMessage as u8);
        payload.extend_from_slice(&body[..len]);
        payload
    }

    #[cfg(feature = "software-crypto")]
    fn test_unicast_packet<'a>(from: PublicKey, payload: &'a [u8]) -> ReceivedPacketRef<'a> {
        test_unicast_packet_with_rx(from, payload, umsh_mac::RxMetadata::default())
    }

    #[cfg(feature = "software-crypto")]
    fn test_unicast_packet_with_rx<'a>(
        from: PublicKey,
        payload: &'a [u8],
        rx: umsh_mac::RxMetadata,
    ) -> ReceivedPacketRef<'a> {
        test_unicast_packet_sourced(from, payload, rx, false)
    }

    /// A received unicast naming its source by full key when `full_source`
    /// is set, and by hint otherwise.
    #[cfg(feature = "software-crypto")]
    fn test_unicast_packet_sourced<'a>(
        from: PublicKey,
        payload: &'a [u8],
        rx: umsh_mac::RxMetadata,
        full_source: bool,
    ) -> ReceivedPacketRef<'a> {
        test_packet_sourced(
            umsh_core::PacketType::Unicast,
            from,
            payload,
            rx,
            full_source,
        )
    }

    /// A received packet of `packet_type` with no destination or group,
    /// naming its source by full key when `full_source` is set.
    #[cfg(feature = "software-crypto")]
    fn test_packet_sourced<'a>(
        packet_type: umsh_core::PacketType,
        from: PublicKey,
        payload: &'a [u8],
        rx: umsh_mac::RxMetadata,
        full_source: bool,
    ) -> ReceivedPacketRef<'a> {
        let wire = Box::leak(payload.to_vec().into_boxed_slice());
        let header = umsh_core::PacketHeader {
            fcf: umsh_core::Fcf::new(packet_type, full_source, false),
            options_range: 0..0,
            flood_hops: None,
            dst: None,
            group: None,
            source: umsh_core::SourceAddrRef::Hint(from.hint()),
            sec_info: None,
            signature: None,
            body_range: 0..wire.len(),
            mic_range: wire.len()..wire.len(),
            total_len: wire.len(),
        };
        ReceivedPacketRef::new(
            wire,
            wire,
            header,
            umsh_core::ParsedOptions::default(),
            Some(from),
            Some(from.hint()),
            true,
            None,
            rx,
        )
    }

    /// A received frame that arrived inside a group—a group unicast, or
    /// the multicast a solicitation can ride.
    #[cfg(feature = "software-crypto")]
    fn test_group_packet<'a>(
        from: PublicKey,
        packet_type: umsh_core::PacketType,
        group_key: &'a umsh_core::GroupKey,
        group_hint: umsh_core::GroupHint,
        payload: &'a [u8],
    ) -> ReceivedPacketRef<'a> {
        let wire = Box::leak(payload.to_vec().into_boxed_slice());
        let header = umsh_core::PacketHeader {
            fcf: umsh_core::Fcf::new(packet_type, false, false),
            options_range: 0..0,
            flood_hops: None,
            dst: None,
            group: Some(group_hint),
            source: umsh_core::SourceAddrRef::Hint(from.hint()),
            sec_info: None,
            signature: None,
            body_range: 0..wire.len(),
            mic_range: wire.len()..wire.len(),
            total_len: wire.len(),
        };
        ReceivedPacketRef::new(
            wire,
            wire,
            header,
            umsh_core::ParsedOptions::default(),
            Some(from),
            Some(from.hint()),
            true,
            Some(crate::GroupInfoRef {
                hint: group_hint,
                key: group_key,
            }),
            umsh_mac::RxMetadata::default(),
        )
    }

    /// A received broadcast frame, as a solicitation would arrive: optionally
    /// carrying an FHOPS byte and a Route option. Only the ranges matter, so
    /// the wire is just the route bytes.
    #[cfg(feature = "software-crypto")]
    fn test_broadcast_packet(
        from: PublicKey,
        flood_hops: Option<u8>,
        route: Option<&'static [u8]>,
    ) -> ReceivedPacketRef<'static> {
        test_broadcast_packet_with_trace(from, flood_hops, route, None)
    }

    /// As above, plus an accumulated trace of repeater hints (carried as a
    /// hints-only trace)—what a steered solicitation looks like once
    /// repeaters have prepended themselves to it.
    #[cfg(feature = "software-crypto")]
    fn test_broadcast_packet_with_trace(
        from: PublicKey,
        flood_hops: Option<u8>,
        route: Option<&'static [u8]>,
        hints: Option<&'static [u8]>,
    ) -> ReceivedPacketRef<'static> {
        let trace = hints.map(|hints| {
            let mut value = vec![0xFE];
            value.extend_from_slice(hints);
            &*Box::leak(value.into_boxed_slice())
        });
        test_broadcast_packet_with_traces(from, flood_hops, route, trace)
    }

    /// As above, with `trace` the whole Trace option value, in any form.
    #[cfg(feature = "software-crypto")]
    fn test_broadcast_packet_with_traces(
        from: PublicKey,
        flood_hops: Option<u8>,
        route: Option<&'static [u8]>,
        trace: Option<&'static [u8]>,
    ) -> ReceivedPacketRef<'static> {
        let route_len = route.map_or(0, <[u8]>::len);
        let trace_len = trace.map_or(0, <[u8]>::len);
        let options_len = route_len + trace_len;
        let mut bytes = route.map_or_else(Vec::new, <[u8]>::to_vec);
        bytes.extend_from_slice(trace.unwrap_or(&[]));
        let wire: &'static [u8] = Box::leak(bytes.into_boxed_slice());
        let mut options = umsh_core::ParsedOptions::default();
        if route.is_some() {
            options.source_route = Some(0..route_len);
        }
        if trace.is_some() {
            options.trace = Some(route_len..route_len + trace_len);
        }
        let header = umsh_core::PacketHeader {
            fcf: umsh_core::Fcf::new(umsh_core::PacketType::Broadcast, false, false),
            options_range: 0..options_len,
            flood_hops: flood_hops.map(umsh_core::FloodHops),
            dst: None,
            group: None,
            source: umsh_core::SourceAddrRef::Hint(from.hint()),
            sec_info: None,
            signature: None,
            body_range: options_len..wire.len(),
            mic_range: wire.len()..wire.len(),
            total_len: wire.len(),
        };
        ReceivedPacketRef::new(
            wire,
            &wire[options_len..],
            header,
            options,
            Some(from),
            Some(from.hint()),
            false,
            None,
            umsh_mac::RxMetadata::default(),
        )
    }

    #[cfg(feature = "software-crypto")]
    #[derive(Clone, Default)]
    struct FakeMac {
        state: Rc<RefCell<FakeMacState>>,
    }

    #[cfg(feature = "software-crypto")]
    #[derive(Default)]
    struct FakeMacState {
        random_blocks: VecDeque<[u8; 32]>,
        next_peer_id: u8,
        next_ephemeral_id: u8,
        now_ms: u64,
        unicasts: Vec<SentUnicast>,
        broadcasts: Vec<(Vec<u8>, SendOptions)>,
        multicasts: Vec<(GroupKey, Vec<u8>, SendOptions)>,
        removed_ephemerals: Vec<LocalIdentityId>,
        peers: Vec<(PublicKey, PeerId)>,
        /// The peers the application holds, once each.
        contacts: Vec<PublicKey>,
        /// One entry per session hold.
        session_holds: Vec<PublicKey>,
        groups: Vec<umsh_core::GroupKey>,
        observations: Vec<umsh_mac::TransmitterObservation>,
        own_key: Option<PublicKey>,
        /// Parks `add_peer`, as a busy MAC would.
        hold_add_peer: bool,
        /// Fails every unicast.
        refuse_sends: bool,
        /// What the next `next_event` reports, in order.
        events: VecDeque<(LocalIdentityId, MacEventRef<'static>)>,
        /// Retired addresses watched, with their parent and peer.
        retired: Vec<(LocalIdentityId, PublicKey, PublicKey)>,
        /// The receipts the next unicasts get, in order; 42 once spent.
        receipts: VecDeque<u32>,
        /// The sends cancelled, in order.
        cancelled: Vec<(LocalIdentityId, SendReceipt)>,
        /// Session keys registered and not yet removed.
        meet_identities: Vec<LocalIdentityId>,
        /// How many session keys fit at once; unlimited when `None`.
        meet_room: Option<usize>,
        /// Identities with a frame still awaiting its acknowledgment.
        in_flight: Vec<LocalIdentityId>,
        /// Peers whose acknowledgment has completed a send of ours.
        acknowledged: Vec<PublicKey>,
    }

    #[cfg(feature = "software-crypto")]
    #[derive(Clone, Debug, PartialEq, Eq)]
    struct SentUnicast {
        from: LocalIdentityId,
        to: PublicKey,
        payload: Vec<u8>,
        options: SendOptions,
        /// The group a group unicast went out on; `None` for plain unicast.
        group: Option<GroupKey>,
    }

    #[cfg(feature = "software-crypto")]
    impl FakeMac {
        fn new(random_blocks: Vec<[u8; 32]>) -> Self {
            Self {
                state: Rc::new(RefCell::new(FakeMacState {
                    random_blocks: random_blocks.into(),
                    next_peer_id: 0,
                    next_ephemeral_id: 10,
                    now_ms: 1_000,
                    ..FakeMacState::default()
                })),
            }
        }

        fn take_unicasts(&self) -> Vec<SentUnicast> {
            core::mem::take(&mut self.state.borrow_mut().unicasts)
        }

        fn take_broadcasts(&self) -> Vec<(Vec<u8>, SendOptions)> {
            core::mem::take(&mut self.state.borrow_mut().broadcasts)
        }

        fn take_multicasts(&self) -> Vec<(GroupKey, Vec<u8>, SendOptions)> {
            core::mem::take(&mut self.state.borrow_mut().multicasts)
        }

        fn holds_group(&self, key: &umsh_core::GroupKey) -> bool {
            self.state.borrow().groups.iter().any(|k| k.0 == key.0)
        }

        fn observe(&self, hint: umsh_core::RepeaterHint, rssi_dbm: i16, snr: umsh_hal::Snr) {
            let mut state = self.state.borrow_mut();
            let last_seen_ms = state.now_ms;
            state.observations.push(umsh_mac::TransmitterObservation {
                hint,
                rssi_snr: Some((rssi_dbm, snr)),
                last_seen_ms,
            });
        }

        fn set_own_key(&self, key: PublicKey) {
            self.state.borrow_mut().own_key = Some(key);
        }

        /// Have the next pump cycle report `event` under `identity`.
        fn script(&self, identity: LocalIdentityId, event: MacEventRef<'static>) {
            self.state.borrow_mut().events.push_back((identity, event));
        }

        /// Give the next unicasts `receipts`, in order.
        fn hand_out_receipts(&self, receipts: &[u32]) {
            self.state.borrow_mut().receipts.extend(receipts);
        }

        fn next_receipt(&self) -> SendReceipt {
            SendReceipt(self.state.borrow_mut().receipts.pop_front().unwrap_or(42))
        }
    }

    #[cfg(feature = "software-crypto")]
    impl MacBackend for FakeMac {
        type SendError = SendError;
        type CapacityError = CapacityError;
        type RunError = core::convert::Infallible;

        async fn next_event(
            &self,
            mut on_event: impl FnMut(LocalIdentityId, umsh_mac::MacEventRef<'_>),
        ) -> Result<(), Self::RunError> {
            // The events a test scripted, taken before any is reported so
            // that a callback may script more for the next cycle.
            let events: Vec<_> = self.state.borrow_mut().events.drain(..).collect();
            for (identity, event) in events {
                on_event(identity, event);
            }
            Ok(())
        }

        async fn hold_peer(
            &self,
            key: PublicKey,
            holder: PeerHolder,
        ) -> Result<PeerId, MacBackendError<Self::SendError, Self::CapacityError>> {
            core::future::poll_fn(|_| {
                if self.state.borrow().hold_add_peer {
                    Poll::Pending
                } else {
                    Poll::Ready(())
                }
            })
            .await;
            let mut state = self.state.borrow_mut();
            match holder {
                PeerHolder::Application if !state.contacts.contains(&key) => {
                    state.contacts.push(key)
                }
                PeerHolder::Application => {}
                PeerHolder::Session => state.session_holds.push(key),
            }
            if let Some((_, existing)) = state
                .peers
                .iter()
                .find(|(existing_key, _)| *existing_key == key)
            {
                return Ok(*existing);
            }
            let peer_id = PeerId(state.next_peer_id);
            state.next_peer_id = state.next_peer_id.wrapping_add(1);
            state.peers.push((key, peer_id));
            Ok(peer_id)
        }

        async fn release_peer(&self, key: &PublicKey, holder: PeerHolder) -> bool {
            let mut state = self.state.borrow_mut();
            if !state.peers.iter().any(|(existing, _)| existing == key) {
                return false;
            }
            let holds = match holder {
                PeerHolder::Application => &mut state.contacts,
                PeerHolder::Session => &mut state.session_holds,
            };
            let held = match holds.iter().position(|held| held == key) {
                Some(index) => {
                    holds.remove(index);
                    true
                }
                None => false,
            };
            let still_held = state.contacts.contains(key) || state.session_holds.contains(key);
            if !held && (holder == PeerHolder::Session || still_held) {
                return false;
            }
            if !still_held {
                state.peers.retain(|(existing, _)| existing != key);
            }
            true
        }

        async fn ensure_transient_peer(&self, key: &PublicKey) -> bool {
            let mut state = self.state.borrow_mut();
            if !state.peers.iter().any(|(existing, _)| existing == key) {
                let peer_id = PeerId(state.next_peer_id);
                state.next_peer_id = state.next_peer_id.wrapping_add(1);
                state.peers.push((*key, peer_id));
            }
            true
        }

        async fn is_application_peer(&self, key: &PublicKey) -> bool {
            self.state.borrow().contacts.contains(key)
        }

        async fn is_acknowledged_peer(&self, key: &PublicKey) -> bool {
            self.state.borrow().acknowledged.contains(key)
        }

        async fn for_each_peer(&self, f: &mut dyn FnMut(PublicKey)) {
            let peers: Vec<PublicKey> = self.state.borrow().peers.iter().map(|(k, _)| *k).collect();
            for peer in peers {
                f(peer);
            }
        }

        async fn add_private_group(
            &self,
            key: umsh_core::GroupKey,
        ) -> Result<(), MacBackendError<Self::SendError, Self::CapacityError>> {
            let mut state = self.state.borrow_mut();
            if !state.groups.iter().any(|k| k.0 == key.0) {
                state.groups.push(key);
            }
            Ok(())
        }

        async fn add_public_group(
            &self,
            _name: &str,
        ) -> Result<(), MacBackendError<Self::SendError, Self::CapacityError>> {
            Ok(())
        }

        async fn remove_group(&self, key: &umsh_core::GroupKey) -> bool {
            let mut state = self.state.borrow_mut();
            let before = state.groups.len();
            state.groups.retain(|k| k.0 != key.0);
            state.groups.len() != before
        }

        async fn send_broadcast(
            &self,
            _from: LocalIdentityId,
            payload: &[u8],
            options: &SendOptions,
        ) -> Result<SendReceipt, MacBackendError<Self::SendError, Self::CapacityError>> {
            self.state
                .borrow_mut()
                .broadcasts
                .push((payload.to_vec(), options.clone()));
            Ok(SendReceipt(99))
        }

        async fn send_multicast(
            &self,
            _from: LocalIdentityId,
            group: &GroupKey,
            payload: &[u8],
            options: &SendOptions,
        ) -> Result<SendReceipt, MacBackendError<Self::SendError, Self::CapacityError>> {
            self.state
                .borrow_mut()
                .multicasts
                .push((*group, payload.to_vec(), options.clone()));
            Ok(SendReceipt(99))
        }

        async fn payload_capacity(
            &self,
            _from: LocalIdentityId,
            _destination: umsh_mac::SendDestination<'_>,
            _options: &SendOptions,
        ) -> Result<usize, MacBackendError<Self::SendError, Self::CapacityError>> {
            Ok(255)
        }

        async fn send_unicast(
            &self,
            from: LocalIdentityId,
            dst: &PublicKey,
            payload: &[u8],
            options: &SendOptions,
        ) -> Result<Option<SendReceipt>, MacBackendError<Self::SendError, Self::CapacityError>>
        {
            if self.state.borrow().refuse_sends {
                return Err(MacBackendError::Send(SendError::PeerMissing));
            }
            self.state.borrow_mut().unicasts.push(SentUnicast {
                from,
                to: *dst,
                payload: payload.to_vec(),
                options: options.clone(),
                group: None,
            });
            Ok(Some(self.next_receipt()))
        }

        async fn send_group_unicast(
            &self,
            from: LocalIdentityId,
            dst: &PublicKey,
            group: &GroupKey,
            payload: &[u8],
            options: &SendOptions,
        ) -> Result<Option<SendReceipt>, MacBackendError<Self::SendError, Self::CapacityError>>
        {
            self.state.borrow_mut().unicasts.push(SentUnicast {
                from,
                to: *dst,
                payload: payload.to_vec(),
                options: options.clone(),
                group: Some(*group),
            });
            Ok(Some(self.next_receipt()))
        }

        async fn cancel_send(&self, identity_id: LocalIdentityId, receipt: SendReceipt) {
            self.state
                .borrow_mut()
                .cancelled
                .push((identity_id, receipt));
        }

        async fn fill_random(&self, dest: &mut [u8]) {
            let mut state = self.state.borrow_mut();
            let next = state.random_blocks.pop_front().expect("test rng exhausted");
            dest.copy_from_slice(&next[..dest.len()]);
        }

        async fn now_ms(&self) -> u64 {
            self.state.borrow().now_ms
        }

        async fn wake_by(&self, _deadline_ms: u64) {}

        async fn register_ephemeral(
            &self,
            _parent: LocalIdentityId,
            _identity: SoftwareIdentity,
            _peer: umsh_mac::PfsSessionPeer,
        ) -> Result<LocalIdentityId, MacBackendError<Self::SendError, Self::CapacityError>>
        {
            let mut state = self.state.borrow_mut();
            let id = LocalIdentityId(state.next_ephemeral_id);
            state.next_ephemeral_id = state.next_ephemeral_id.wrapping_add(1);
            Ok(id)
        }

        async fn register_meet_identity(
            &self,
            _parent: LocalIdentityId,
            _identity: SoftwareIdentity,
        ) -> Result<LocalIdentityId, MacBackendError<Self::SendError, Self::CapacityError>>
        {
            let mut state = self.state.borrow_mut();
            if state
                .meet_room
                .is_some_and(|room| state.meet_identities.len() >= room)
            {
                return Err(MacBackendError::Capacity(CapacityError));
            }
            let id = LocalIdentityId(state.next_ephemeral_id);
            state.next_ephemeral_id = state.next_ephemeral_id.wrapping_add(1);
            state.meet_identities.push(id);
            Ok(id)
        }

        async fn remove_ephemeral(&self, id: LocalIdentityId) -> bool {
            let mut state = self.state.borrow_mut();
            state.meet_identities.retain(|meet| *meet != id);
            state.removed_ephemerals.push(id);
            true
        }

        async fn has_frames_in_flight(&self, id: LocalIdentityId) -> bool {
            self.state.borrow().in_flight.contains(&id)
        }

        async fn watch_retired_address(
            &self,
            parent: LocalIdentityId,
            address: PublicKey,
            peer: PublicKey,
        ) -> bool {
            let mut state = self.state.borrow_mut();
            state.retired.retain(|(_, watched, _)| *watched != address);
            state.retired.push((parent, address, peer));
            true
        }

        async fn forget_retired_address(&self, address: &PublicKey) -> bool {
            let mut state = self.state.borrow_mut();
            let before = state.retired.len();
            state.retired.retain(|(_, watched, _)| watched != address);
            state.retired.len() != before
        }

        async fn for_each_transmitter_observation(
            &self,
            f: &mut dyn FnMut(umsh_mac::TransmitterObservation),
        ) {
            let observations = self.state.borrow().observations.clone();
            for observation in observations {
                f(observation);
            }
        }

        async fn identity_public_key(&self, _id: LocalIdentityId) -> Option<PublicKey> {
            self.state.borrow().own_key
        }
    }

    #[cfg(feature = "software-crypto")]
    fn parse_owned_mac_command(payload: &[u8]) -> OwnedMacCommand {
        OwnedMacCommand::from(
            crate::parse_mac_command_payload(umsh_core::PacketType::Unicast, payload).unwrap(),
        )
    }

    #[cfg(feature = "software-crypto")]
    fn block_on_ready<F: Future>(future: F) -> F::Output {
        fn raw_waker() -> RawWaker {
            fn clone(_: *const ()) -> RawWaker {
                raw_waker()
            }
            fn wake(_: *const ()) {}
            fn wake_by_ref(_: *const ()) {}
            fn drop(_: *const ()) {}

            RawWaker::new(
                core::ptr::null(),
                &RawWakerVTable::new(clone, wake, wake_by_ref, drop),
            )
        }

        let waker = unsafe { Waker::from_raw(raw_waker()) };
        let mut context = Context::from_waker(&waker);
        let mut future = pin!(future);
        match future.as_mut().poll(&mut context) {
            Poll::Ready(value) => value,
            Poll::Pending => panic!("test future unexpectedly returned Poll::Pending"),
        }
    }

    /// Polls `future` once and reports whether it parked.
    #[cfg(feature = "software-crypto")]
    fn parks<F: Future>(future: core::pin::Pin<&mut F>) -> bool {
        future
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    }

    // --- Identity Request responder ---

    #[cfg(feature = "software-crypto")]
    fn responder_node(mac: &FakeMac) -> crate::LocalNode<FakeMac> {
        responder_node_and_dispatcher(mac).0
    }

    /// A responder node, and the dispatcher that settles its sends' tickets.
    #[cfg(feature = "software-crypto")]
    fn responder_node_and_dispatcher(
        mac: &FakeMac,
    ) -> (
        crate::LocalNode<FakeMac>,
        Rc<RefCell<crate::dispatch::EventDispatcher>>,
    ) {
        use crate::node::{LocalNode, LocalNodeState, NodeMembership};
        let dispatcher = Rc::new(RefCell::new(crate::dispatch::EventDispatcher::new()));
        let membership = Rc::new(RefCell::new(NodeMembership::new()));
        let state = Rc::new(RefCell::new(LocalNodeState::new()));
        let node = LocalNode::new(
            LocalIdentityId(1),
            mac.clone(),
            dispatcher.clone(),
            membership,
            state,
        );
        (node, dispatcher)
    }

    /// The ways the MAC settles an acknowledged send: acknowledged, timed
    /// out, or abandoned unaired.
    #[cfg(feature = "software-crypto")]
    fn settlements(receipt: SendReceipt) -> [MacEventRef<'static>; 3] {
        let peer = PublicKey([0x41; 32]);
        [
            MacEventRef::AckReceived {
                peer,
                receipt,
                route_retry: 0,
                flooded: false,
                rx: Default::default(),
                hop_count: None,
                trace: None,
                report: None,
            },
            MacEventRef::AckTimeout { peer, receipt },
            MacEventRef::TxAbandoned {
                identity_id: LocalIdentityId(1),
                receipt: Some(receipt),
                reason: umsh_mac::TxAbandonReason::ChannelBusy,
            },
        ]
    }

    #[cfg(feature = "software-crypto")]
    fn test_profile(public_key: PublicKey) -> crate::NodeIdentityProfile {
        crate::NodeIdentityProfile::new(
            public_key,
            crate::NodeRole::Repeater,
            crate::NodeCapabilities::REPEATER | crate::NodeCapabilities::TEXT_MESSAGES,
        )
        .with_name("repeater-1")
    }

    #[cfg(feature = "software-crypto")]
    #[test]
    fn responder_answers_selected_request_with_unicast_identity() {
        let mac = FakeMac::new(Vec::new());
        let node = responder_node(&mac);
        let our_key = PublicKey([0x11; 32]);
        let requester = PublicKey([0x41; 32]);
        node.enable_identity_responder_default(test_profile(our_key));

        // A request that filters on our hint and carries a nonce.
        let options = crate::mac_command::IdentityRequestBuilder::new()
            .nonce(0xCAFE_F00D)
            .unwrap()
            .filter_hint(&our_key.hint())
            .unwrap()
            .build();
        let packet = test_unicast_packet(requester, &[]);

        let plan = node
            .evaluate_identity_request(&packet, requester, &options, 0)
            .expect("responder should produce a reply plan");
        block_on_ready(node.send_identity_response(plan));

        let unicasts = mac.take_unicasts();
        assert_eq!(unicasts.len(), 1, "exactly one unicast reply");
        let reply = &unicasts[0];
        assert_eq!(reply.to, requester, "reply is addressed to the requester");
        // An authenticated unicast came from a requester that holds our
        // key, so our hint suffices.
        assert!(!reply.options.full_source);
        // A targeted request gets an immediate reply; only broadcast and
        // multicast solicitations are jittered.
        assert_eq!(reply.options.tx_delay_ms, None);

        assert_eq!(reply.payload[0], umsh_core::PayloadType::NodeIdentity as u8);
        let identity = crate::NodeIdentityPayload::from_bytes(&reply.payload[1..]).unwrap();
        assert_eq!(identity.role, crate::NodeRole::Repeater);
        assert_eq!(identity.name.as_deref(), Some("repeater-1"));
        assert_eq!(identity.nonce, Some(0xCAFE_F00D), "request nonce echoed");
        assert!(identity.signature.is_none(), "responses are unsigned");
    }

    /// A request sent as a group unicast concealed both endpoints behind the
    /// group key. The identity reply follows it back onto that group rather
    /// than naming the pair in the clear.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn identity_response_follows_a_group_unicast_request_onto_its_group() {
        let mac = FakeMac::new(Vec::new());
        let node = responder_node(&mac);
        let our_key = PublicKey([0x11; 32]);
        let requester = PublicKey([0x41; 32]);
        node.enable_identity_responder_default(test_profile(our_key));

        let group_key = umsh_core::GroupKey([0x5A; 32]);
        let group_hint = umsh_core::GroupHint([0xC1, 0xD2]);
        let options = crate::mac_command::IdentityRequestBuilder::new()
            .filter_hint(&our_key.hint())
            .unwrap()
            .build();
        let packet = test_group_packet(
            requester,
            umsh_core::PacketType::GroupUnicast,
            &group_key,
            group_hint,
            &[],
        );

        let plan = node
            .evaluate_identity_request(&packet, requester, &options, 0)
            .expect("responder should produce a reply plan");
        block_on_ready(node.send_identity_response(plan));

        let sent = mac.take_unicasts();
        assert_eq!(sent.len(), 1);
        assert_eq!(
            sent[0].group,
            Some(group_key),
            "a group unicast request must not be answered off its group"
        );
    }

    /// A multicast solicitation carries a group too, but every node it
    /// selects answers the same frame; targeted unicast replies are what keep
    /// one solicitation from filling the group with them.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn identity_response_to_a_multicast_solicitation_stays_unicast() {
        let mac = FakeMac::new(vec![[0x12; 32]]);
        let node = responder_node(&mac);
        let our_key = PublicKey([0x11; 32]);
        let requester = PublicKey([0x41; 32]);
        node.enable_identity_responder_default(test_profile(our_key));

        let group_key = umsh_core::GroupKey([0x5A; 32]);
        let group_hint = umsh_core::GroupHint([0xC1, 0xD2]);
        let options = crate::mac_command::IdentityRequestBuilder::new()
            .filter_hint(&our_key.hint())
            .unwrap()
            .build();
        let packet = test_group_packet(
            requester,
            umsh_core::PacketType::Multicast,
            &group_key,
            group_hint,
            &[],
        );

        let plan = node
            .evaluate_identity_request(&packet, requester, &options, 0)
            .expect("responder should produce a reply plan");
        block_on_ready(node.send_identity_response(plan));

        let sent = mac.take_unicasts();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].group, None);
        // A group MIC shows only that the requester holds the group key, not
        // ours: the reply names us in full.
        assert!(sent[0].options.full_source);
    }

    /// No respond policy can answer a broadcast by hint: the requester may
    /// never have stored our key, and could not open the reply.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn a_hint_only_policy_still_answers_a_broadcast_in_full() {
        let mac = FakeMac::new(vec![[0x12; 32]]);
        let node = responder_node(&mac);
        let our_key = PublicKey([0x11; 32]);
        let requester = PublicKey([0x41; 32]);
        node.enable_identity_responder(test_profile(our_key), |_| {
            crate::RespondDecision::Respond { full_source: false }
        });

        let options = crate::mac_command::IdentityRequestBuilder::new()
            .filter_hint(&our_key.hint())
            .unwrap()
            .build();
        let packet = test_broadcast_packet(requester, None, None);
        let plan = node
            .evaluate_identity_request(&packet, requester, &options, 0)
            .expect("a selected broadcast is answered");
        block_on_ready(node.send_identity_response(plan));

        let sent = mac.take_unicasts();
        assert_eq!(sent.len(), 1);
        assert!(sent[0].options.full_source);
    }

    #[cfg(feature = "software-crypto")]
    #[test]
    fn responder_answers_broadcast_solicitation_with_delayed_full_source_reply() {
        let mac = FakeMac::new(vec![[0x12; 32]]);
        let node = responder_node(&mac);
        let our_key = PublicKey([0x11; 32]);
        let requester = PublicKey([0x41; 32]);
        node.enable_identity_responder_default(test_profile(our_key));

        let options = crate::mac_command::IdentityRequestBuilder::new()
            .nonce(0x0000_BEEF)
            .unwrap()
            .filter_role(crate::NodeRole::Repeater)
            .unwrap()
            .build();
        let packet = test_broadcast_packet(requester, None, None);

        let plan = node
            .evaluate_identity_request(&packet, requester, &options, 0)
            .expect("selected broadcast solicitation produces a plan");
        block_on_ready(node.send_identity_response(plan));

        let unicasts = mac.take_unicasts();
        assert_eq!(unicasts.len(), 1);
        let reply = &unicasts[0];
        assert_eq!(reply.to, requester);
        // A broadcast is unauthenticated, so the requester may lack our key.
        assert!(reply.options.full_source);
        // The reply is held for a random slice of the 30-second window so the
        // selected nodes do not all answer the same frame at once.
        let delay = reply
            .options
            .tx_delay_ms
            .expect("broadcast replies are jittered");
        assert!((500..=30_000).contains(&delay));
        // No FILTER_NODE_HINT narrowed the solicitation, so the reply stays
        // inside the one hop the request was allowed: no FHOPS field.
        assert_eq!(reply.options.flood_hops, None);
    }

    /// A `FILTER_NODE_HINT` names one answering node, so the solicitation may
    /// be flood routed and the reply keeps its normal flood budget.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn responder_answers_flood_routed_narrowed_by_hint_solicitation() {
        let mac = FakeMac::new(vec![[0x12; 32]]);
        let node = responder_node(&mac);
        let our_key = PublicKey([0x11; 32]);
        let requester = PublicKey([0x41; 32]);
        node.enable_identity_responder_default(test_profile(our_key));

        let options = crate::mac_command::IdentityRequestBuilder::new()
            .filter_hint(&our_key.hint())
            .unwrap()
            .build();
        // FHOPS_REM=2, FHOPS_ACC=1: repeated once, two hops of budget left.
        let repeated = test_broadcast_packet(requester, Some(0x21), None);

        let plan = node
            .evaluate_identity_request(&repeated, requester, &options, 0)
            .expect("a hint-filtered solicitation may be flood routed");
        block_on_ready(node.send_identity_response(plan));

        let unicasts = mac.take_unicasts();
        assert_eq!(unicasts.len(), 1);
        assert!(
            unicasts[0].options.flood_hops.is_some(),
            "the reply may be flooded back to a requester that named us"
        );
        assert_eq!(
            unicasts[0].options.tx_delay_ms, None,
            "a whole hint names one node, so the reply goes out at once"
        );
    }

    /// A one-byte prefix keeps the hold: it selects a 256th of everything the
    /// request reaches, and a hint-filtered request may be flood routed, so
    /// that fraction is of the whole mesh rather than one neighborhood.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn responder_holds_a_reply_to_a_one_byte_hint_prefix() {
        let mac = FakeMac::new(vec![[0x12; 32]]);
        let node = responder_node(&mac);
        let our_key = PublicKey([0x11; 32]);
        let requester = PublicKey([0x41; 32]);
        node.enable_identity_responder_default(test_profile(our_key));

        let options = crate::mac_command::IdentityRequestBuilder::new()
            .filter_hint_prefix(&our_key.hint().0[..1])
            .unwrap()
            .build();
        let packet = test_broadcast_packet(requester, None, None);

        let plan = node
            .evaluate_identity_request(&packet, requester, &options, 0)
            .expect("a one-byte prefix still selects the nodes it covers");
        block_on_ready(node.send_identity_response(plan));

        let unicasts = mac.take_unicasts();
        assert_eq!(unicasts.len(), 1);
        let delay = unicasts[0]
            .options
            .tx_delay_ms
            .expect("a prefix this short may select a crowd, which is held");
        assert!((500..=30_000).contains(&delay));
    }

    /// The shape that identifies an intermediate hop: the requester knows only
    /// the two-byte repeater hint a route named it by, steers the ask to the hop
    /// before it so it arrives with an empty Route option, and gets an answer
    /// back down the trace the request accumulated on the way.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn responder_answers_a_repeater_hint_prefix_and_replies_down_the_trace() {
        let mac = FakeMac::new(vec![[0x12; 32]]);
        let node = responder_node(&mac);
        let our_key = PublicKey([0x11; 32]);
        let requester = PublicKey([0x41; 32]);
        node.enable_identity_responder_default(test_profile(our_key));

        // Two bytes of our own hint—everything a route reveals about us.
        let repeater_hint = &our_key.hint().0[..2];
        let options = crate::mac_command::IdentityRequestBuilder::new()
            .filter_hint_prefix(repeater_hint)
            .unwrap()
            .build();
        // Steered here, so the Route option arrived emptied, and traced, so
        // the repeater that carried it prepended its own hint.
        let steered =
            test_broadcast_packet_with_trace(requester, Some(0x00), Some(&[]), Some(&[0x12, 0x34]));

        let plan = node
            .evaluate_identity_request(&steered, requester, &options, 0)
            .expect("a repeater-hint prefix selects the node it names");
        block_on_ready(node.send_identity_response(plan));

        let unicasts = mac.take_unicasts();
        assert_eq!(unicasts.len(), 1);
        assert_eq!(
            unicasts[0].options.source_route.as_deref(),
            Some([umsh_core::RepeaterHint([0x12, 0x34])].as_slice()),
            "the reply retraces the path the question came by"
        );
        assert_eq!(
            unicasts[0].options.tx_delay_ms, None,
            "two bytes name one node, so there is no crowd of replies to spread"
        );
        assert!(
            unicasts[0].options.trace,
            "the reply records its own path, or the requester ends the \
             exchange holding no route back to us"
        );

        // A hint that is a prefix of somebody else's is not a prefix of ours.
        let stranger = crate::mac_command::IdentityRequestBuilder::new()
            .filter_hint_prefix(&[repeater_hint[0], repeater_hint[1] ^ 0xFF])
            .unwrap()
            .build();
        assert!(
            node.evaluate_identity_request(&steered, requester, &stranger, 0)
                .is_none(),
            "a prefix naming another repeater selects nobody here"
        );
    }

    /// An ask after a hint goes where it is aimed and never floods: to
    /// direct range with no route, or along the one given, traced so the
    /// answer has a way home.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn an_identity_request_is_aimed_and_never_floods() {
        let mac = FakeMac::new(vec![[0x12; 32], [0x13; 32]]);
        let node = responder_node(&mac);
        let hint = umsh_core::RepeaterHint([0xA0, 0x9A]);
        let filter = crate::IdentityFilter {
            hint_prefix: Some(&hint.0),
            ..Default::default()
        };

        block_on_ready(node.request_identities(&filter, &[])).unwrap();
        let sent = mac.take_broadcasts();
        let [(payload, options)] = &sent[..] else {
            panic!("one request");
        };
        let Ok(crate::MacCommand::IdentityRequest { options: body }) =
            crate::mac_command::parse(&payload[1..])
        else {
            panic!("an identity request");
        };
        let filters = crate::mac_command::IdentityRequestFilters::new(body);
        assert!(filters.narrowed_by_hint());
        assert!(filters.nonce().unwrap().is_some());
        assert!(options.full_source);
        assert_eq!(options.flood_hops, None);
        assert_eq!(options.source_route, None);
        assert!(!options.trace);

        let route = [umsh_core::RepeaterHint([1, 2])];
        block_on_ready(node.request_identities(&filter, &route)).unwrap();
        let sent = mac.take_broadcasts();
        let [(_, options)] = &sent[..] else {
            panic!("one request");
        };
        assert_eq!(options.source_route.as_deref(), Some(&route[..]));
        assert!(options.trace);
        assert_eq!(options.flood_hops, None, "a route lends no flood budget");
    }

    /// A request aimed at one peer names us by our full key, whatever the
    /// caller's options say: a peer that never stored it would drop a
    /// request it cannot open.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn a_targeted_identity_request_names_us_in_full() {
        let mac = FakeMac::new(vec![[0x12; 32]]);
        let node = responder_node(&mac);
        let peer = block_on_ready(node.peer(PublicKey([0x55; 32]))).unwrap();

        block_on_ready(peer.request_identity(&SendOptions::default())).unwrap();
        let sent = mac.take_unicasts();
        let [request] = &sent[..] else {
            panic!("one request");
        };
        let Ok(crate::MacCommand::IdentityRequest { options: body }) =
            crate::mac_command::parse(&request.payload[1..])
        else {
            panic!("an identity request");
        };
        let filters = crate::mac_command::IdentityRequestFilters::new(body);
        assert!(filters.nonce().unwrap().is_some());
        assert!(request.options.full_source);
    }

    /// A group ask names us by our full key, whatever the caller's options
    /// say: the member it finds may not know us, and could not seal its
    /// answer to a hint.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn a_group_identity_request_names_us_in_full() {
        let mac = FakeMac::new(vec![[0x12; 32]]);
        let node = test_node(mac.clone());
        let group = crate::Group::private(umsh_core::GroupKey([0x66; 32]), "trail");
        let bound = block_on_ready(node.join(&group)).unwrap();

        let hint = PublicKey([0x55; 32]).hint();
        block_on_ready(bound.request_identity(&hint, &SendOptions::default())).unwrap();
        let sent = mac.take_multicasts();
        let [(key, payload, options)] = &sent[..] else {
            panic!("one request");
        };
        assert_eq!(key, group.key());
        assert!(matches!(
            crate::mac_command::parse(&payload[1..]),
            Ok(crate::MacCommand::IdentityRequest { .. })
        ));
        assert!(options.full_source);
    }

    /// One solicitation gets one reply, however many copies of it arrive.
    ///
    /// A request is unauthenticated and carries no frame counter, so nothing
    /// below the node layer can recognize a repeat of one; a repeater that
    /// carried a copy it should have left alone used to buy the requester an
    /// extra reply from every node in earshot.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn responder_answers_one_solicitation_once() {
        let mac = FakeMac::new(vec![[0x12; 32], [0x13; 32], [0x14; 32]]);
        let node = responder_node(&mac);
        let our_key = PublicKey([0x11; 32]);
        let requester = PublicKey([0x41; 32]);
        node.enable_identity_responder_default(test_profile(our_key));

        let options = crate::mac_command::IdentityRequestBuilder::new()
            .nonce(0x0000_BEEF)
            .unwrap()
            .filter_role(crate::NodeRole::Repeater)
            .unwrap()
            .build();
        let packet = test_broadcast_packet(requester, None, None);

        let plan = node
            .evaluate_identity_request(&packet, requester, &options, 1_000)
            .expect("the first copy is answered");
        block_on_ready(node.send_identity_response(plan));

        // A second copy arriving while the first reply is still held in the
        // transmit queue, and a third once it has aired.
        assert!(
            node.evaluate_identity_request(&packet, requester, &options, 3_000)
                .is_none(),
            "a copy arriving mid-hold must not queue a second reply"
        );
        assert!(
            node.evaluate_identity_request(&packet, requester, &options, 45_000)
                .is_none(),
            "nor one arriving after the first reply aired"
        );
        assert_eq!(mac.take_unicasts().len(), 1, "exactly one reply");

        // A fresh nonce is the requester asking again, and is answered.
        let asked_again = crate::mac_command::IdentityRequestBuilder::new()
            .nonce(0x0000_F00D)
            .unwrap()
            .filter_role(crate::NodeRole::Repeater)
            .unwrap()
            .build();
        let plan = node
            .evaluate_identity_request(&packet, requester, &asked_again, 46_000)
            .expect("a new solicitation is a new question");
        block_on_ready(node.send_identity_response(plan));
        assert_eq!(mac.take_unicasts().len(), 1);

        // So is the same nonce once the suppression window has passed.
        let plan = node
            .evaluate_identity_request(&packet, requester, &options, 200_000)
            .expect("suppression is a window, not a permanent refusal");
        block_on_ready(node.send_identity_response(plan));
        assert_eq!(mac.take_unicasts().len(), 1);
    }

    /// A unicast request is no solicitation: the MAC already drops a replayed
    /// copy, so one that reaches the responder again is the requester
    /// retrying, and is answered each time, with its nonce or without.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn responder_answers_every_retry_of_a_unicast_request() {
        let mac = FakeMac::new(Vec::new());
        let node = responder_node(&mac);
        node.enable_identity_responder_default(test_profile(PublicKey([0x11; 32])));
        let requester = PublicKey([0x41; 32]);
        let packet = test_unicast_packet(requester, &[]);

        let with_nonce = crate::mac_command::IdentityRequestBuilder::new()
            .nonce(0x0000_BEEF)
            .unwrap()
            .build();
        let without_nonce = crate::mac_command::IdentityRequestBuilder::new().build();
        for options in [&with_nonce, &without_nonce] {
            for now_ms in [1_000, 3_000] {
                assert!(
                    node.evaluate_identity_request(&packet, requester, options, now_ms)
                        .is_some(),
                    "a retried unicast request is answered"
                );
            }
        }
    }

    /// Suppression names a solicitation, not a peer: two requesters asking at
    /// once both get an answer.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn responder_answers_every_requester_that_asks() {
        let mac = FakeMac::new(vec![[0x12; 32], [0x13; 32]]);
        let node = responder_node(&mac);
        let our_key = PublicKey([0x11; 32]);
        node.enable_identity_responder_default(test_profile(our_key));

        let options = crate::mac_command::IdentityRequestBuilder::new()
            .nonce(0x0000_BEEF)
            .unwrap()
            .filter_role(crate::NodeRole::Repeater)
            .unwrap()
            .build();

        // Same nonce, different askers—a nonce is only unique to its sender.
        for requester in [PublicKey([0x41; 32]), PublicKey([0x42; 32])] {
            let packet = test_broadcast_packet(requester, None, None);
            let plan = node
                .evaluate_identity_request(&packet, requester, &options, 1_000)
                .expect("each requester is owed an answer");
            block_on_ready(node.send_identity_response(plan));
        }
        assert_eq!(mac.take_unicasts().len(), 2);
    }

    /// Two requesters whose keys share a hint are still two requesters. A
    /// hint is cheap to grind a key to match, and suppression keyed on one
    /// would let a stranger silence the answers owed to the node it copied.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn responder_does_not_merge_requesters_that_share_a_hint() {
        let mac = FakeMac::new(Vec::new());
        let node = responder_node(&mac);
        let our_key = PublicKey([0x11; 32]);
        node.enable_identity_responder_default(test_profile(our_key));

        let options = crate::mac_command::IdentityRequestBuilder::new()
            .nonce(0x0000_BEEF)
            .unwrap()
            .filter_hint(&our_key.hint())
            .unwrap()
            .build();
        let genuine = PublicKey([0x41; 32]);
        let mut grinder = [0x99; 32];
        grinder[..3].copy_from_slice(&genuine.0[..3]);
        let grinder = PublicKey(grinder);
        assert_eq!(genuine.hint(), grinder.hint());

        for requester in [grinder, genuine] {
            let packet = test_broadcast_packet(requester, None, None);
            assert!(
                node.evaluate_identity_request(&packet, requester, &options, 1_000)
                    .is_some(),
                "each key is owed its own answer"
            );
        }
    }

    /// Several hint filters select their union, one node per filter, so the
    /// request is held to the rules for one that no hint narrows: answered
    /// only unrepeated, after the scatter delay, and not flooded back.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn responder_treats_a_request_naming_several_hints_as_unnarrowed() {
        let mac = FakeMac::new(Vec::new());
        let node = responder_node(&mac);
        let our_key = PublicKey([0x11; 32]);
        let requester = PublicKey([0x41; 32]);
        node.enable_identity_responder_default(test_profile(our_key));

        let options = crate::mac_command::IdentityRequestBuilder::new()
            .filter_hint(&our_key.hint())
            .unwrap()
            .filter_hint(&umsh_core::NodeHint([0x22, 0x33, 0x44]))
            .unwrap()
            .build();

        let direct = test_broadcast_packet(requester, None, None);
        let plan = node
            .evaluate_identity_request(&direct, requester, &options, 0)
            .expect("the request still selects this node");
        assert!(plan.delayed, "a union of hints is a crowd, so it is held");
        assert!(plan.no_flood, "and its reply stays in the neighborhood");

        let repeated = test_broadcast_packet(PublicKey([0x42; 32]), Some(0x21), None);
        assert!(
            node.evaluate_identity_request(&repeated, PublicKey([0x42; 32]), &options, 0)
                .is_none(),
            "a flooded request naming several nodes is not answered"
        );
    }

    /// A broadcast request authenticates nobody, and its reply goes to
    /// whoever its source names. Replies to such requesters come out of a
    /// small bucket; an authenticated requester is not charged.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn responder_rate_limits_replies_to_unauthenticated_requesters() {
        let mac = FakeMac::new(Vec::new());
        let node = responder_node(&mac);
        let our_key = PublicKey([0x11; 32]);
        node.enable_identity_responder_default(test_profile(our_key));

        let options = crate::mac_command::IdentityRequestBuilder::new()
            .nonce(0x0000_BEEF)
            .unwrap()
            .filter_hint(&our_key.hint())
            .unwrap()
            .build();
        let ask = |seed: u8, now_ms: u64| {
            let requester = PublicKey([seed; 32]);
            let packet = test_broadcast_packet(requester, None, None);
            node.evaluate_identity_request(&packet, requester, &options, now_ms)
                .is_some()
        };

        // A flood of requests, each from a different claimed source.
        let answered = (0..32u8).filter(|seed| ask(0x40 + seed, 1_000)).count();
        assert_eq!(answered, 4, "the burst, and no more");
        assert_eq!(node.identity_requests_rate_limited(), 28);

        // A requester whose frame authenticated it is answered regardless.
        let known = PublicKey([0x77; 32]);
        let unicast = test_unicast_packet(known, &[]);
        assert!(
            node.evaluate_identity_request(&unicast, known, &options, 1_000)
                .is_some()
        );

        // The bucket earns replies back over time, not all at once.
        assert!(ask(0x80, 16_000), "one reply earned after 15 s");
        assert!(!ask(0x81, 16_000));
        assert_eq!(node.identity_requests_rate_limited(), 29);

        // Re-enabling with a new profile keeps the budget it had spent.
        node.enable_identity_responder_default(test_profile(our_key));
        assert!(!ask(0x82, 16_000));
    }

    #[cfg(feature = "software-crypto")]
    #[test]
    fn responder_drops_repeated_or_routed_broadcast_solicitations() {
        let mac = FakeMac::new(Vec::new());
        let node = responder_node(&mac);
        let our_key = PublicKey([0x11; 32]);
        let requester = PublicKey([0x41; 32]);
        node.enable_identity_responder_default(test_profile(our_key));
        let options = crate::mac_command::IdentityRequestBuilder::new()
            .filter_role(crate::NodeRole::Repeater)
            .unwrap()
            .build();

        // A nonzero FHOPS byte marks a request that was flood routed, and no
        // FILTER_NODE_HINT narrows this one to a single answering node.
        let repeated = test_broadcast_packet(requester, Some(0x21), None);
        assert!(
            node.evaluate_identity_request(&repeated, requester, &options, 0)
                .is_none()
        );

        // A non-empty Route option is a steered request. That holds whatever
        // the filters say, so check it with a hint filter too.
        let routed = test_broadcast_packet(requester, None, Some(&[0xAB, 0xCD]));
        assert!(
            node.evaluate_identity_request(&routed, requester, &options, 0)
                .is_none()
        );
        let hint_options = crate::mac_command::IdentityRequestBuilder::new()
            .filter_hint(&our_key.hint())
            .unwrap()
            .build();
        assert!(
            node.evaluate_identity_request(&routed, requester, &hint_options, 0)
                .is_none()
        );

        // A zeroed FHOPS byte and a present-but-empty Route option are fine.
        let clean = test_broadcast_packet(requester, Some(0x00), Some(&[]));
        assert!(
            node.evaluate_identity_request(&clean, requester, &options, 0)
                .is_some()
        );
    }

    /// A steered solicitation arrives with its Route option emptied by the
    /// repeaters that spent it and a trace route they filled in on the way.
    /// That trace is the requester's only path home—the reply carries no
    /// flood budget, and receiving a broadcast teaches the MAC no route—so
    /// the reply must go back down it, copied verbatim rather than reversed.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn responder_routes_its_reply_back_down_the_requests_trace() {
        let mac = FakeMac::new(vec![[0x00; 32]]);
        let node = responder_node(&mac);
        let our_key = PublicKey([0x11; 32]);
        let requester = PublicKey([0x41; 32]);
        node.enable_identity_responder_default(test_profile(our_key));
        let options = crate::mac_command::IdentityRequestBuilder::new()
            .filter_role(crate::NodeRole::Repeater)
            .unwrap()
            .build();

        // Two repeaters carried it: each consumed its own hint from the Route
        // option, leaving it empty, and prepended itself to the trace.
        let steered = test_broadcast_packet_with_trace(
            requester,
            Some(0x00),
            Some(&[]),
            Some(&[0x12, 0x34, 0xAB, 0xCD]),
        );
        let plan = node
            .evaluate_identity_request(&steered, requester, &options, 0)
            .expect("an emptied route is an arrived request, and we answer it");
        block_on_ready(node.send_identity_response(plan));

        let unicasts = mac.take_unicasts();
        assert_eq!(unicasts.len(), 1);
        let reply = &unicasts[0];
        let route = reply
            .options
            .source_route
            .as_ref()
            .expect("the reply is steered back");
        // Same order as the trace: repeaters prepend, so an accumulated trace
        // already reads as the path back.
        assert_eq!(
            route.as_slice(),
            &[
                umsh_core::RepeaterHint([0x12, 0x34]),
                umsh_core::RepeaterHint([0xAB, 0xCD])
            ]
        );
        // And still no flood budget: routing it home must not also license
        // every repeater that hears it to flood it onward.
        assert_eq!(reply.options.flood_hops, None);
    }

    /// A trace on the way in is answered by a trace on the way back
    /// (beacons.md § Path Discovery, bidirectional establishment). The
    /// question taught this node a path home; without a trace on the answer
    /// the requester learns nothing, because a routed reply arrives with its
    /// Route option consumed and its `FHOPS_ACC` counting only the tail.
    ///
    #[cfg(feature = "software-crypto")]
    #[test]
    fn identity_response_mirrors_the_trace_options_its_request_carried() {
        let mac = FakeMac::new(vec![[0x00; 32]]);
        let node = responder_node(&mac);
        let our_key = PublicKey([0x11; 32]);
        let requester = PublicKey([0x41; 32]);
        node.enable_identity_responder_default(test_profile(our_key));
        let options = crate::mac_command::IdentityRequestBuilder::new()
            .filter_role(crate::NodeRole::Repeater)
            .unwrap()
            .build();

        let steered = test_broadcast_packet_with_traces(
            requester,
            Some(0x00),
            Some(&[]),
            Some(&[0x12, 0x34, 0x5A, 0x00]),
        );
        let plan = node
            .evaluate_identity_request(&steered, requester, &options, 0)
            .expect("a steered solicitation is answered");
        block_on_ready(node.send_identity_response(plan));

        let unicasts = mac.take_unicasts();
        assert_eq!(unicasts.len(), 1);
        let reply = &unicasts[0];
        assert!(reply.options.trace, "the trace is mirrored");
        // The mirror rides alongside the steering rather than replacing it:
        // the route is how the answer gets home, the trace is what the
        // requester keeps from it.
        assert_eq!(
            reply.options.source_route.as_deref(),
            Some([umsh_core::RepeaterHint([0x12, 0x34])].as_slice())
        );
    }

    /// A request that asked for no path to be recorded gets none back. The
    /// responder mirrors what it was sent and invents nothing; whether an
    /// unrouted reply still earns a trace is the MAC's discovery floor to
    /// decide, not the responder's.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn identity_response_to_an_untraced_request_mirrors_nothing() {
        let mac = FakeMac::new(vec![[0x00; 32]]);
        let node = responder_node(&mac);
        let our_key = PublicKey([0x11; 32]);
        let requester = PublicKey([0x41; 32]);
        node.enable_identity_responder_default(test_profile(our_key));
        let options = crate::mac_command::IdentityRequestBuilder::new()
            .filter_hint(&our_key.hint())
            .unwrap()
            .build();

        let packet = test_broadcast_packet(requester, None, None);
        let plan = node
            .evaluate_identity_request(&packet, requester, &options, 0)
            .expect("a hint-filtered solicitation is answered");
        block_on_ready(node.send_identity_response(plan));

        let unicasts = mac.take_unicasts();
        assert_eq!(unicasts.len(), 1);
        assert!(!unicasts[0].options.trace);
    }

    /// The ordinary in-range case is unchanged: no trace in, no route out,
    /// and above all no empty Route option on the wire.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn responder_leaves_an_untraced_reply_unrouted() {
        let mac = FakeMac::new(vec![[0x00; 32]]);
        let node = responder_node(&mac);
        let our_key = PublicKey([0x11; 32]);
        let requester = PublicKey([0x41; 32]);
        node.enable_identity_responder_default(test_profile(our_key));
        let options = crate::mac_command::IdentityRequestBuilder::new()
            .filter_role(crate::NodeRole::Repeater)
            .unwrap()
            .build();

        let direct = test_broadcast_packet(requester, None, None);
        let plan = node
            .evaluate_identity_request(&direct, requester, &options, 0)
            .expect("a zero-hop solicitation is answered");
        block_on_ready(node.send_identity_response(plan));

        let unicasts = mac.take_unicasts();
        assert_eq!(unicasts.len(), 1);
        assert!(unicasts[0].options.source_route.is_none());
        assert_eq!(unicasts[0].options.flood_hops, None);
    }

    #[cfg(feature = "software-crypto")]
    #[test]
    fn responder_ignores_request_that_filters_exclude() {
        let mac = FakeMac::new(Vec::new());
        let node = responder_node(&mac);
        let our_key = PublicKey([0x11; 32]);
        node.enable_identity_responder_default(test_profile(our_key));

        // Filter targets a different hint → we are not selected.
        let other_hint = PublicKey([0x99; 32]).hint();
        let options = crate::mac_command::IdentityRequestBuilder::new()
            .filter_hint(&other_hint)
            .unwrap()
            .build();
        let packet = test_unicast_packet(PublicKey([0x41; 32]), &[]);

        assert!(
            node.evaluate_identity_request(&packet, PublicKey([0x41; 32]), &options, 0)
                .is_none()
        );
    }

    #[cfg(feature = "software-crypto")]
    #[test]
    fn responder_respects_ignore_policy() {
        let mac = FakeMac::new(Vec::new());
        let node = responder_node(&mac);
        let our_key = PublicKey([0x11; 32]);
        node.enable_identity_responder(test_profile(our_key), |_ctx| {
            crate::RespondDecision::Ignore
        });

        // No filters → selects everyone, so only the policy can decline.
        let options = crate::mac_command::IdentityRequestBuilder::new().build();
        let packet = test_unicast_packet(PublicKey([0x41; 32]), &[]);

        assert!(
            node.evaluate_identity_request(&packet, PublicKey([0x41; 32]), &options, 0)
                .is_none()
        );
    }

    /// Advertisements are built from the installed profile, so a node that
    /// has opted out of being discovered must still be able to read it back.
    /// Silencing the responder with a policy rather than uninstalling it is
    /// what keeps the two independent.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn never_respond_policy_keeps_the_profile_readable() {
        let mac = FakeMac::new(Vec::new());
        let node = responder_node(&mac);
        let our_key = PublicKey([0x11; 32]);
        node.enable_identity_responder(test_profile(our_key), crate::never_respond_policy);

        let options = crate::mac_command::IdentityRequestBuilder::new().build();
        let packet = test_unicast_packet(PublicKey([0x41; 32]), &[]);
        assert!(
            node.evaluate_identity_request(&packet, PublicKey([0x41; 32]), &options, 0)
                .is_none(),
            "a silenced responder answers nothing"
        );
        assert_eq!(
            node.with_identity_profile(|profile| profile.public_key),
            Some(our_key),
            "yet the profile an advertisement is built from is still there"
        );
    }

    #[cfg(feature = "software-crypto")]
    #[test]
    fn responder_disabled_yields_no_plan() {
        let mac = FakeMac::new(Vec::new());
        let node = responder_node(&mac);
        let options = crate::mac_command::IdentityRequestBuilder::new().build();
        let packet = test_unicast_packet(PublicKey([0x41; 32]), &[]);
        assert!(
            node.evaluate_identity_request(&packet, PublicKey([0x41; 32]), &options, 0)
                .is_none()
        );
    }

    /// The default policy names us by hint only to a requester that must
    /// already hold our key: one whose unicast or group unicast opened under
    /// the pairwise keys. A group MIC on a multicast, or a broadcast, proves
    /// nothing of the kind.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn default_policy_full_source_tracks_authentication() {
        use crate::PacketFamily::{Broadcast, GroupUnicast, Multicast, Unicast};
        use crate::identity_responder::{IdentityRequestContext, default_respond_policy};
        use crate::mac_command::IdentityRequestFilters;

        let full_source = |family: crate::PacketFamily, source_authenticated: bool| {
            let ctx = IdentityRequestContext {
                from_key: PublicKey([0x41; 32]),
                from_hint: None,
                source_authenticated,
                sender_authenticated: source_authenticated,
                has_full_source: false,
                group: None,
                family,
                filters: IdentityRequestFilters::new(&[]),
                rssi: None,
                snr: None,
                trace: None,
            };
            match default_respond_policy(&ctx) {
                crate::RespondDecision::Respond { full_source } => full_source,
                crate::RespondDecision::Ignore => panic!("the default policy answers"),
            }
        };

        assert!(!full_source(Unicast, true));
        assert!(!full_source(GroupUnicast, true));
        assert!(full_source(Unicast, false));
        assert!(full_source(GroupUnicast, false));
        assert!(full_source(Multicast, true));
        assert!(full_source(Multicast, false));
        assert!(full_source(Broadcast, true));
        assert!(full_source(Broadcast, false));
    }

    // --- Peer Repeaters responder ---

    #[cfg(feature = "software-crypto")]
    fn peer_identity(name: &str, regions: &[&str]) -> crate::NodeIdentityPayload {
        crate::NodeIdentityPayload {
            role: crate::NodeRole::Repeater,
            capabilities: crate::NodeCapabilities::REPEATER,
            name: Some(String::from(name)),
            location: None,
            altitude_m: None,
            timestamp: None,
            supported_regions: Some(regions.iter().map(|text| String::from(*text)).collect()),
            nonce: None,
            signature: None,
        }
    }

    /// The request options a requester would put on the wire.
    #[cfg(feature = "software-crypto")]
    fn peer_repeaters_request(nonce: Option<u16>, cursor: Option<&[u8]>) -> Vec<u8> {
        let mut builder = crate::mac_command::PeerRepeatersRequestBuilder::new();
        if let Some(nonce) = nonce {
            builder = builder.nonce(nonce).unwrap();
        }
        if let Some(cursor) = cursor {
            builder = builder.cursor(cursor).unwrap();
        }
        builder.build()
    }

    /// Pull the one response the responder sent back off the fake MAC and
    /// reparse it exactly as a receiver would.
    #[cfg(feature = "software-crypto")]
    /// The peer-repeater listing names the neighborhood around this node. A
    /// request that arrived concealed on a group is answered there, not in
    /// the open.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn peer_repeaters_response_follows_a_group_unicast_request_onto_its_group() {
        let mac = FakeMac::new(Vec::new());
        let node = responder_node(&mac);
        node.enable_peer_repeaters_responder();
        let group = GroupKey([0x5A; 32]);

        block_on_ready(node.answer_peer_repeaters_request(
            PublicKey([0x41; 32]),
            Some(group),
            &peer_repeaters_request(Some(7), None),
            None,
        ));

        let sent = mac.take_unicasts();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].group, Some(group));
    }

    /// A page goes back along this node's own route to the asker, which the
    /// request arriving says nothing about. The ack is what tells this node
    /// that route failed.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn a_peer_repeaters_response_asks_for_an_ack() {
        let mac = FakeMac::new(Vec::new());
        let node = responder_node(&mac);
        node.enable_peer_repeaters_responder();

        block_on_ready(node.answer_peer_repeaters_request(
            PublicKey([0x41; 32]),
            None,
            &peer_repeaters_request(Some(7), None),
            None,
        ));

        let sent = mac.take_unicasts();
        assert_eq!(sent.len(), 1);
        assert!(sent[0].options.ack_requested);
        // Acknowledging it earns the asker no standing.
        assert!(sent[0].options.reply);
    }

    /// The acknowledged page can flood back as far as its request came, and
    /// a hop more, so its Route Retry reaches an asker beyond the usual
    /// budget. A plain answer, which has no Route Retry, keeps the usual
    /// budget however far its request claims to have come; so does a near
    /// asker's.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn a_page_reaches_as_far_as_its_request_came() {
        let mac = FakeMac::new(Vec::new());
        let (node, dispatcher) = responder_node_and_dispatcher(&mac);
        node.enable_peer_repeaters_responder();
        let request = peer_repeaters_request(Some(7), None);
        let usual = SendOptions::default().flood_hops;
        let answer = |asker: u8, hops: u8| {
            block_on_ready(node.answer_peer_repeaters_request(
                PublicKey([asker; 32]),
                None,
                &request,
                Some(hops),
            ));
            mac.take_unicasts().remove(0).options
        };

        let far = answer(0x41, 9);
        assert!(far.ack_requested);
        assert_eq!(far.flood_hops, Some(9));

        let plain = answer(0x42, 9);
        assert!(!plain.ack_requested);
        assert_eq!(plain.flood_hops, usual);

        let [acked, ..] = settlements(SendReceipt(42));
        dispatcher
            .borrow_mut()
            .dispatch_ticket_state(LocalIdentityId(1), &acked);
        let near = answer(0x43, 2);
        assert!(near.ack_requested);
        assert_eq!(near.flood_hops, usual);
    }

    /// However the page in flight is settled, the next page is acknowledged
    /// again.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn a_settled_page_lets_the_next_be_acknowledged() {
        let request = peer_repeaters_request(Some(7), None);
        for index in 0..3 {
            let mac = FakeMac::new(Vec::new());
            let (node, dispatcher) = responder_node_and_dispatcher(&mac);
            node.enable_peer_repeaters_responder();
            let answer = |asker: u8| {
                block_on_ready(node.answer_peer_repeaters_request(
                    PublicKey([asker; 32]),
                    None,
                    &request,
                    None,
                ));
                mac.take_unicasts().remove(0).options.ack_requested
            };

            assert!(answer(0x41));
            assert!(!answer(0x42), "held back while the first is in flight");
            let settlement = settlements(SendReceipt(42))[index].clone();
            dispatcher
                .borrow_mut()
                .dispatch_ticket_state(LocalIdentityId(1), &settlement);
            assert!(answer(0x43), "settlement {index}");
        }
    }

    /// Only one page is acknowledged at a time: while one is unanswered,
    /// the next goes out as a plain answer, so askers who never acknowledge
    /// cannot fill the responder's pending-ack slots.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn a_second_page_in_flight_is_not_acknowledged() {
        let mac = FakeMac::new(Vec::new());
        let node = responder_node(&mac);
        node.enable_peer_repeaters_responder();
        let request = peer_repeaters_request(Some(7), None);

        block_on_ready(node.answer_peer_repeaters_request(
            PublicKey([0x41; 32]),
            None,
            &request,
            None,
        ));
        block_on_ready(node.answer_peer_repeaters_request(
            PublicKey([0x42; 32]),
            None,
            &request,
            None,
        ));

        let sent = mac.take_unicasts();
        assert_eq!(sent.len(), 2);
        assert!(sent[0].options.ack_requested);
        assert!(!sent[1].options.ack_requested);
    }

    /// Pull the one response the responder sent back off the fake MAC and
    /// reparse it exactly as a receiver would.
    #[cfg(feature = "software-crypto")]
    fn sent_response(mac: &FakeMac) -> (PublicKey, Vec<u8>) {
        let mut unicasts = mac.take_unicasts();
        assert_eq!(unicasts.len(), 1, "exactly one response frame");
        let sent = unicasts.remove(0);
        assert_eq!(
            sent.payload[0],
            umsh_core::PayloadType::MacCommand as u8,
            "responses travel as MAC commands"
        );
        let body = match crate::mac_command::parse(&sent.payload[1..]).unwrap() {
            crate::mac_command::MacCommand::PeerRepeatersResponse { body } => body.to_vec(),
            other => panic!("expected a Peer Repeaters Response, got {other:?}"),
        };
        (sent.to, body)
    }

    /// A node is not its own neighbor, whichever source names it: its own
    /// advertisement heard back, or a trace that begins with its own hint.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn the_listing_never_names_the_node_itself() {
        let mac = FakeMac::new(Vec::new());
        let own = PublicKey([0x5A; 32]);
        mac.set_own_key(own);
        let node = responder_node(&mac);
        node.observe_peer_identity(
            own,
            &peer_identity("Myself", &[]),
            crate::IdentityUpdate::Replace,
            None,
            0,
        );
        node.observe_peer_identity(
            PublicKey([0xAA; 32]),
            &peer_identity("Ridge", &[]),
            crate::IdentityUpdate::Replace,
            None,
            0,
        );
        mac.observe(
            umsh_core::RepeaterHint([own.0[0], own.0[1]]),
            -82,
            umsh_hal::Snr::from_decibels(27),
        );

        let peers = block_on_ready(node.peer_repeaters());
        let names: Vec<Option<&str>> = peers.iter().map(|peer| peer.name.as_deref()).collect();
        assert_eq!(names, [Some("Ridge")]);
    }

    #[cfg(feature = "software-crypto")]
    #[test]
    fn a_disabled_responder_answers_nothing() {
        let mac = FakeMac::new(Vec::new());
        let node = responder_node(&mac);
        node.observe_peer_identity(
            PublicKey([0xAA; 32]),
            &peer_identity("Ridge", &[]),
            crate::IdentityUpdate::Replace,
            None,
            0,
        );

        block_on_ready(node.answer_peer_repeaters_request(
            PublicKey([0x41; 32]),
            None,
            &peer_repeaters_request(None, None),
            None,
        ));
        assert!(mac.take_unicasts().is_empty());
    }

    /// A node that answers only some askers answers them, however they
    /// asked, and nobody else.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn a_responder_kept_to_its_askers_answers_only_them() {
        let mac = FakeMac::new(Vec::new());
        let node = responder_node(&mac);
        let asker = PublicKey([0x41; 32]);
        node.enable_peer_repeaters_responder_for(&[asker.0]);
        let request = peer_repeaters_request(Some(7), None);

        block_on_ready(node.answer_peer_repeaters_request(
            PublicKey([0x42; 32]),
            None,
            &request,
            None,
        ));
        assert!(mac.take_unicasts().is_empty(), "a stranger");

        block_on_ready(node.answer_peer_repeaters_request(asker, None, &request, None));
        assert_eq!(sent_response(&mac).0, asker);

        let group = GroupKey([0x5A; 32]);
        block_on_ready(node.answer_peer_repeaters_request(asker, Some(group), &request, None));
        assert_eq!(sent_response(&mac).0, asker, "group unicast");
    }

    #[cfg(feature = "software-crypto")]
    #[test]
    fn a_response_echoes_the_nonce_and_reports_what_both_sources_know() {
        let mac = FakeMac::new(Vec::new());
        let node = responder_node(&mac);
        node.enable_peer_repeaters_responder();

        let peer = PublicKey([0xAA; 32]);
        // Heard advertising at one signal, then heard forwarding at another;
        // the forwarding is newer, so its figures are the ones reported.
        node.observe_peer_identity(
            peer,
            &peer_identity("Ridge", &["SJC", "0x1234"]),
            crate::IdentityUpdate::Replace,
            Some((-60, umsh_hal::Snr::from_decibels(8))),
            0,
        );
        mac.observe(
            umsh_core::RepeaterHint([peer.0[0], peer.0[1]]),
            -95,
            umsh_hal::Snr::from_decibels(2),
        );
        // A hop nothing has an identity for still names itself in a trace.
        mac.observe(
            umsh_core::RepeaterHint([0x11, 0x22]),
            -70,
            umsh_hal::Snr::from_decibels(-4),
        );

        let requester = PublicKey([0x41; 32]);
        block_on_ready(node.answer_peer_repeaters_request(
            requester,
            None,
            &peer_repeaters_request(Some(0xBEEF), None),
            None,
        ));

        let (to, body) = sent_response(&mac);
        assert_eq!(to, requester);
        let view = crate::mac_command::PeerRepeatersResponseView::new(&body);
        assert_eq!(view.nonce(), Some(0xBEEF), "request nonce echoed");
        assert_eq!(view.total(), Some(2));
        assert_eq!(view.cursor(), None, "one page held everything");

        let entries: Vec<_> = view.entries().collect();
        assert_eq!(entries.len(), 2);

        assert_eq!(entries[0].hint(), Some(&peer.hint().0[..]));
        assert_eq!(entries[0].name(), Some("Ridge"));
        let (rssi, snr) = entries[0].rssi_snr().unwrap();
        assert_eq!(rssi, -95);
        assert_eq!(snr, umsh_hal::Snr::from_decibels(2));
        assert_eq!(
            entries[0].regions().collect::<Vec<_>>(),
            vec![[0x78, 0x53], [0x12, 0x34]],
            "the identity's region strings arrive as derived codes"
        );

        assert_eq!(
            entries[1].hint(),
            Some(&[0x11, 0x22][..]),
            "an unclaimed observation is named by its repeater hint alone"
        );
        assert_eq!(entries[1].name(), None);
        assert_eq!(entries[1].rssi_snr().unwrap().0, -70);
        assert!(entries[1].regions().next().is_none());
    }

    #[cfg(feature = "software-crypto")]
    #[test]
    fn a_full_table_pages_and_the_cursor_resumes_where_it_stopped() {
        let mac = FakeMac::new(Vec::new());
        let node = responder_node(&mac);
        node.enable_peer_repeaters_responder();

        // Long names, so the entries are large enough that one page cannot
        // hold the whole table.
        for seed in 0..crate::peer_repeaters::MAX_PEER_REPEATERS as u8 {
            node.observe_peer_identity(
                PublicKey([seed; 32]),
                &peer_identity(&format!("Repeater number {seed:08}"), &["Rogue Valley"]),
                crate::IdentityUpdate::Replace,
                None,
                0,
            );
        }

        let requester = PublicKey([0x41; 32]);
        let mut seen: Vec<Vec<u8>> = Vec::new();
        let mut cursor: Option<Vec<u8>> = None;
        let mut pages = 0;
        loop {
            block_on_ready(node.answer_peer_repeaters_request(
                requester,
                None,
                &peer_repeaters_request(Some(1), cursor.as_deref()),
                None,
            ));
            let (_, body) = sent_response(&mac);
            let view = crate::mac_command::PeerRepeatersResponseView::new(&body);
            assert_eq!(
                view.total(),
                Some(crate::peer_repeaters::MAX_PEER_REPEATERS as u8),
                "every page reports the whole listing's size"
            );
            seen.extend(
                view.entries()
                    .filter_map(|entry| entry.hint().map(Vec::from)),
            );
            pages += 1;
            assert!(pages < 10, "paging should terminate");
            match view.cursor() {
                Some(next) => cursor = Some(next.to_vec()),
                None => break,
            }
        }

        assert!(pages > 1, "the table did not fit one page");
        assert_eq!(seen.len(), crate::peer_repeaters::MAX_PEER_REPEATERS);
        for seed in 0..crate::peer_repeaters::MAX_PEER_REPEATERS as u8 {
            assert!(
                seen.contains(&Vec::from(&PublicKey([seed; 32]).hint().0[..])),
                "every repeater was listed exactly once across the pages"
            );
        }
        let mut sorted = seen.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(
            sorted.len(),
            seen.len(),
            "no entry was repeated across pages"
        );
    }

    /// A cursor names a place in a listing. If the listing has changed since,
    /// resuming into it would skip or repeat peers, so the walk restarts.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn a_cursor_from_a_changed_listing_restarts_the_walk() {
        let mac = FakeMac::new(Vec::new());
        let node = responder_node(&mac);
        node.enable_peer_repeaters_responder();
        for seed in 0..3u8 {
            node.observe_peer_identity(
                PublicKey([seed; 32]),
                &peer_identity("Peer", &[]),
                crate::IdentityUpdate::Replace,
                None,
                0,
            );
        }

        // A cursor whose generation matches resumes; index 2 leaves one entry.
        let generation = 3u16.to_be_bytes();
        block_on_ready(node.answer_peer_repeaters_request(
            PublicKey([0x41; 32]),
            None,
            &peer_repeaters_request(None, Some(&[generation[0], generation[1], 2])),
            None,
        ));
        let (_, body) = sent_response(&mac);
        let view = crate::mac_command::PeerRepeatersResponseView::new(&body);
        assert_eq!(view.entries().count(), 1, "resumed at the third entry");

        // One more identity moves the generation on, and the same cursor is
        // now stale.
        node.observe_peer_identity(
            PublicKey([0x77; 32]),
            &peer_identity("Newcomer", &[]),
            crate::IdentityUpdate::Replace,
            None,
            0,
        );
        block_on_ready(node.answer_peer_repeaters_request(
            PublicKey([0x41; 32]),
            None,
            &peer_repeaters_request(None, Some(&[generation[0], generation[1], 2])),
            None,
        ));
        let (_, body) = sent_response(&mac);
        let view = crate::mac_command::PeerRepeatersResponseView::new(&body);
        assert_eq!(
            view.entries().count(),
            4,
            "the stale cursor restarted the walk"
        );
    }

    /// The listing is the answer even when it is empty—a repeater that
    /// knows of nobody says so rather than staying silent.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn an_empty_neighborhood_still_answers() {
        let mac = FakeMac::new(Vec::new());
        let node = responder_node(&mac);
        node.enable_peer_repeaters_responder();

        block_on_ready(node.answer_peer_repeaters_request(
            PublicKey([0x41; 32]),
            None,
            &peer_repeaters_request(None, None),
            None,
        ));
        let (_, body) = sent_response(&mac);
        let view = crate::mac_command::PeerRepeatersResponseView::new(&body);
        assert_eq!(view.total(), Some(0));
        assert_eq!(view.entries().count(), 0);
        assert_eq!(view.cursor(), None);
    }

    /// A host and its node, which knows of one repeater by its identity.
    #[cfg(feature = "software-crypto")]
    fn host_knowing_ridge() -> (
        FakeMac,
        crate::Host<FakeMac>,
        crate::LocalNode<FakeMac>,
        PublicKey,
    ) {
        let mac = FakeMac::new(vec![[7u8; 32]]);
        let mut host = crate::Host::new(mac.clone());
        let node = host.add_node(LocalIdentityId(1));
        let ridge = PublicKey([0xAA; 32]);
        node.observe_peer_identity(
            ridge,
            &peer_identity("Ridge", &[]),
            crate::IdentityUpdate::Replace,
            None,
            0,
        );
        (mac, host, node, ridge)
    }

    /// The MAC keeps few forwarders and may forget one; what it heard is
    /// already the repeater's by then.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn a_forward_the_mac_has_since_forgotten_still_freshens_its_repeater() {
        let (mac, mut host, node, ridge) = host_knowing_ridge();
        mac.state.borrow_mut().now_ms = 30 * 60_000;
        mac.observe(
            umsh_core::RepeaterHint([ridge.0[0], ridge.0[1]]),
            -80,
            umsh_hal::Snr::from_decibels(3),
        );
        block_on_ready(host.step()).unwrap();
        mac.state.borrow_mut().observations.clear();
        mac.state.borrow_mut().now_ms = 40 * 60_000;

        let peers = block_on_ready(node.peer_repeaters());
        assert_eq!(peers[0].last_heard_min, Some(10));
        assert_eq!(peers[0].rssi_dbm, Some(-80));
    }

    #[cfg(feature = "software-crypto")]
    #[test]
    fn a_beacon_heard_off_its_repeater_freshens_it_and_a_forwarded_one_does_not() {
        let (mac, mut host, node, ridge) = host_knowing_ridge();
        mac.state.borrow_mut().now_ms = 30 * 60_000;
        let last_heard = || block_on_ready(node.peer_repeaters())[0].last_heard_min;

        // One hop accumulated: a repeater's copy.
        mac.script(
            LocalIdentityId(1),
            MacEventRef::Received(test_broadcast_packet(ridge, Some(0x21), None)),
        );
        block_on_ready(host.step()).unwrap();
        assert_eq!(last_heard(), Some(30));

        mac.script(
            LocalIdentityId(1),
            MacEventRef::Received(test_broadcast_packet(ridge, None, None)),
        );
        block_on_ready(host.step()).unwrap();
        assert_eq!(last_heard(), Some(0));
    }

    /// A listing that drops a repeater unadvertised for a week has changed,
    /// so a cursor into the listing before it restarts the walk.
    #[cfg(feature = "software-crypto")]
    #[test]
    fn a_listing_leaves_out_a_repeater_unadvertised_for_a_week() {
        let mac = FakeMac::new(Vec::new());
        let node = responder_node(&mac);
        node.enable_peer_repeaters_responder();
        let lifetime = crate::peer_repeaters::IDENTITY_LIFETIME_MS;
        for (seed, at_ms) in [(1u8, 0), (2, lifetime / 2)] {
            node.observe_peer_identity(
                PublicKey([seed; 32]),
                &peer_identity("Peer", &[]),
                crate::IdentityUpdate::Replace,
                None,
                at_ms,
            );
        }
        mac.state.borrow_mut().now_ms = lifetime;

        let generation = 2u16.to_be_bytes();
        block_on_ready(node.answer_peer_repeaters_request(
            PublicKey([0x41; 32]),
            None,
            &peer_repeaters_request(None, Some(&[generation[0], generation[1], 1])),
            None,
        ));
        let (_, body) = sent_response(&mac);
        let view = crate::mac_command::PeerRepeatersResponseView::new(&body);
        assert_eq!(view.total(), Some(1));
        assert_eq!(view.entries().count(), 1, "the walk restarted");
    }
}
