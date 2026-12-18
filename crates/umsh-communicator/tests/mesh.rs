//! Two communicators on a simulated radio link, each over a real MAC and
//! its own soft device, as two boards would run: what one sends, the other
//! keeps, and the sender sees acknowledged.

use std::cell::RefCell;
use std::rc::Rc;
use std::time::{Duration, Instant};

use embassy_sync::blocking_mutex::raw::NoopRawMutex;
use tokio::task::{LocalSet, spawn_local};
use umsh::crypto::software::{SoftwareAes, SoftwareIdentity, SoftwareSha256};
use umsh::crypto::{CryptoEngine, NodeIdentity};
use umsh::mac::test_support::{SimulatedNetwork, SimulatedRadio};
use umsh::mac::{Mac, MacHandle, OperatingPolicy, RepeaterConfig};
use umsh::node::{
    Host, IdentityUpdate, LocalNode, NodeCapabilities, NodeIdentityPayload, NodeRole,
    PfsSessionRecord, PfsStatus,
};
use umsh::tokio_support::{MemoryCounterStore, MemoryKeyValueStore, StdClock, TokioPlatform};
use umsh_communicator::task::{self, Inbox};
use umsh_communicator::{
    Clock, CommunicatorNode, GroupCrypto, MemoryStore, Seeds, WellKnownGroups,
};
use umsh_core::PublicKey;
use umsh_sync::AsyncRefCell;
use umsh_text::node_adapter::RxSummary;
use umsh_ulcp::ids::prop;
use umsh_ulcp_simdev::SimulatedDevice;
use umsh_ux_communicator::model::{
    ChatKind, Chats, Delivery, Exchange, ExchangeEnd, Leg, MeetState, Member, MessageId,
    NearbyDevice, Node, NodeEvent, PingRow, PingView, Stop, Via, Way,
};
use umsh_ux_communicator::models;

mod support;

use support::{Port, device, phone_inserts, provision};

type Platform = TokioPlatform<SimulatedRadio, MemoryCounterStore, MemoryKeyValueStore>;
/// Room for the board's identity and the ephemeral ones its sessions with
/// forward secrecy take, and for routes held by hand, as the device node
/// has.
type MeshMac = Mac<Platform, 5, 16, 4, 8, 8, 255, 32, 8>;

/// A test that stops making progress fails rather than hangs.
const PATIENCE: Duration = Duration::from_secs(20);

/// The board's clock, from when the test started.
struct Since(Instant);

impl Clock for Since {
    fn now_ms(&self) -> u64 {
        self.0.elapsed().as_millis() as u64
    }

    fn wall(&self) -> Option<u32> {
        Some(1_792_247_520 + self.0.elapsed().as_secs() as u32)
    }
}

/// One board: its communicator's node, the soft device it holds its
/// settings on, the device node, and the device identity's key.
struct Board {
    node: &'static CommunicatorNode<Port>,
    sim: Rc<RefCell<SimulatedDevice>>,
    mesh: LocalNode<MacHandle<'static, Platform, 5, 16, 4, 8, 8, 255, 32, 8>>,
    mac: MacHandle<'static, Platform, 5, 16, 4, 8, 8, 255, 32, 8>,
    key: PublicKey,
}

/// Brings a board up on `radio` as the identity `secret` makes: the soft
/// device holds it, and the device node's MAC runs as it.
async fn board(radio: SimulatedRadio, secret: [u8; 32]) -> Board {
    let sim = device();
    provision(&sim, Some(&secret));
    let clock: &'static Since = Box::leak(Box::new(Since(Instant::now())));
    let node: &'static CommunicatorNode<Port> = Box::leak(Box::new(CommunicatorNode::new(
        Port(sim.clone()),
        MemoryStore::new(),
        GroupCrypto::software(),
        &std::alloc::System,
        clock,
        Seeds {
            session_id: u64::from(secret[0]),
            jitter_seed: 2,
        },
    )));
    node.pump();
    assert!(node.started());

    let identity = SoftwareIdentity::from_secret_bytes(&secret);
    let key = *identity.public_key();
    let mac: &'static AsyncRefCell<MeshMac> = Box::leak(Box::new(AsyncRefCell::new(Mac::new(
        radio,
        CryptoEngine::new(SoftwareAes, SoftwareSha256),
        StdClock::new(),
        rand::rng(),
        MemoryCounterStore::default(),
        RepeaterConfig::default(),
        OperatingPolicy::default(),
    ))));
    let handle = MacHandle::new(mac);
    handle.set_auto_register_full_key_peers(true).await;
    let id = handle.add_identity(identity).await.unwrap();
    let mut host = Host::new(handle);
    let mesh = host.add_node(id);
    // The device node's MAC holds the groups its device does, the
    // well-known two among them.
    let well_known = WellKnownGroups::derive();
    for key in [well_known.public, well_known.emergency] {
        mesh.join(&umsh::node::Group::private(key, ""))
            .await
            .unwrap();
    }

    let inbox: &'static Inbox<NoopRawMutex> = Box::leak(Box::new(Inbox::new()));
    std::mem::forget(task::listen(&mesh, inbox, key, WellKnownGroups::derive()));
    // The device node's data pump, as its own task for the life of the
    // test: never raced, never timed out.
    spawn_local(async move {
        host.run().await.unwrap();
    });
    let board = Board {
        node,
        sim,
        mesh: mesh.clone(),
        mac: handle,
        key,
    };
    spawn_local(async move {
        task::run(
            node,
            &mesh,
            inbox,
            |at| tokio::time::sleep(Duration::from_millis(at.saturating_sub(clock.now_ms()))),
            || {},
        )
        .await;
    });
    // Nothing is composed until the device node has measured what a frame
    // carries.
    until("what a frame carries was never measured", || {
        let mut chats = Chats::new();
        node.chats(&mut chats);
        chats
            .iter()
            .any(|chat| node.max_body_len(chat.id).is_some())
    })
    .await;
    board
}

/// Brings a repeater up on `radio` as the identity `secret` makes: a MAC
/// that forwards and does nothing else. Returns its key.
async fn repeater(radio: SimulatedRadio, secret: [u8; 32]) -> PublicKey {
    let identity = SoftwareIdentity::from_secret_bytes(&secret);
    let key = *identity.public_key();
    let config = RepeaterConfig {
        mode: umsh_mac::RepeaterMode::On,
        ..RepeaterConfig::default()
    };
    let mac: &'static AsyncRefCell<MeshMac> = Box::leak(Box::new(AsyncRefCell::new(Mac::new(
        radio,
        CryptoEngine::new(SoftwareAes, SoftwareSha256),
        StdClock::new(),
        rand::rng(),
        MemoryCounterStore::default(),
        config,
        OperatingPolicy::default(),
    ))));
    let handle = MacHandle::new(mac);
    handle.add_identity(identity).await.unwrap();
    spawn_local(async move {
        handle.run(|_, _| {}).await.unwrap();
    });
    key
}

/// Who carried `message` in `chat`, sent by `board`, and how far it got,
/// as its row shows them.
fn how_sent(board: &Board, chat: u32, message: MessageId) -> (Delivery, Option<Via>) {
    let message = board.node.message(chat, message).unwrap();
    (message.delivery, message.via)
}

fn address(key: &PublicKey) -> String {
    umsh_core::base58::encode(&key.0)
        .iter()
        .map(|&digit| char::from(digit))
        .collect()
}

/// Opens `board`'s chat with `peer`, as the user does from here.
fn open_chat_with(board: &Board, peer: &Board) {
    board
        .node
        .direct_chat(&address(&peer.key), "Peer", &board.node.avatar())
        .unwrap();
    while board.node.next_event().is_some() {}
}

/// Waits until `done` holds, failing the test if it never does.
async fn until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !done() {
        assert!(Instant::now() < deadline, "{what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The first direct message to a node that has never heard of us arrives
/// and is acknowledged, and so does the answer.
#[tokio::test(flavor = "current_thread")]
async fn a_direct_message_is_delivered() {
    LocalSet::new()
        .run_until(async {
            let network = SimulatedNetwork::new();
            let near = network.add_radio_with_config(255, 20);
            let far = network.add_radio_with_config(255, 20);
            network.connect_bidirectional(near.id(), far.id());
            let alice = board(near, [0x11; 32]).await;
            let bob = board(far, [0x22; 32]).await;
            // Bob has Alice's chat open: what she says is no request.
            open_chat_with(&bob, &alice);
            while bob.node.next_event().is_some() {}

            let chat = alice
                .node
                .direct_chat(&address(&bob.key), "Bob", &alice.node.avatar())
                .unwrap();
            let sent = alice
                .node
                .send(chat.id, "Meet at the ridge", None, false)
                .unwrap();
            let mut arrived = None;
            let settled = NodeEvent::Settled {
                chat: chat.id,
                message: sent.id,
            };
            let mut settlings = 0;
            until("the message was not delivered", || {
                while let Some(event) = bob.node.next_event() {
                    if let NodeEvent::Arrived { chat, message } = event {
                        arrived = Some((chat, message));
                    }
                }
                while let Some(event) = alice.node.next_event() {
                    settlings += usize::from(event == settled);
                }
                let delivery = alice.node.message(chat.id, sent.id).unwrap().delivery;
                arrived.is_some() && delivery == Delivery::Delivered
            })
            .await;
            // Its acknowledgment is announced as how it came out, once.
            tokio::time::sleep(Duration::from_millis(200)).await;
            while let Some(event) = alice.node.next_event() {
                settlings += usize::from(event == settled);
            }
            assert_eq!(settlings, 1);
            assert_eq!(alice.node.latest_sent(chat.id), Some(sent.id));
            let (chat, message) = arrived.unwrap();
            let message = bob.node.message(chat, message).unwrap();
            assert_eq!(&*message.text, "Meet at the ridge");
            assert_eq!(
                bob.node.chat(chat).unwrap().kind,
                ChatKind::Peer {
                    hops: Some(1),
                    manual: false
                }
            );

            // The answer goes back the same way.
            while alice.node.next_event().is_some() {}
            let answer = bob.node.send(chat, "On my way", None, false).unwrap();
            let mut answered = false;
            until("the answer was not delivered", || {
                while let Some(event) = alice.node.next_event() {
                    answered |= matches!(event, NodeEvent::Arrived { .. });
                }
                let delivery = bob.node.message(chat, answer.id).unwrap().delivery;
                answered && delivery == Delivery::Delivered
            })
            .await;
        })
        .await;
}

/// A message too long for one frame is announced as having come out once,
/// when its last fragment is acknowledged, not as each one is.
#[tokio::test(flavor = "current_thread")]
async fn a_long_message_settles_once_all_of_it_is_acknowledged() {
    LocalSet::new()
        .run_until(async {
            let network = SimulatedNetwork::new();
            let near = network.add_radio_with_config(255, 20);
            let far = network.add_radio_with_config(255, 20);
            network.connect_bidirectional(near.id(), far.id());
            let alice = board(near, [0x11; 32]).await;
            let bob = board(far, [0x22; 32]).await;

            let chat = alice
                .node
                .direct_chat(&address(&bob.key), "Bob", &alice.node.avatar())
                .unwrap();
            while alice.node.next_event().is_some() {}
            let text = "Meet at the ridge, then the saddle, then down the far side. ".repeat(8);
            let sent = alice.node.send(chat.id, &text, None, false).unwrap();
            let settled = NodeEvent::Settled {
                chat: chat.id,
                message: sent.id,
            };
            let mut settlings = 0;
            let mut changes = 0;
            until("the message was not delivered", || {
                while bob.node.next_event().is_some() {}
                while let Some(event) = alice.node.next_event() {
                    settlings += usize::from(event == settled);
                    changes += usize::from(matches!(
                        event,
                        NodeEvent::MessageChanged { message, .. } if message == sent.id
                    ));
                }
                alice.node.message(chat.id, sent.id).unwrap().delivery == Delivery::Delivered
            })
            .await;
            tokio::time::sleep(Duration::from_millis(200)).await;
            while let Some(event) = alice.node.next_event() {
                settlings += usize::from(event == settled);
            }
            assert!(changes > 0, "its fragments were heard of on the way");
            assert_eq!(settlings, 1);
        })
        .await;
}

/// Waits until `alice` and `bob` both hold a session with forward secrecy
/// with each other, or neither does.
async fn until_secrecy(alice: &Board, bob: &Board, held: bool) {
    let deadline = Instant::now() + PATIENCE;
    loop {
        let alice_holds = alice.mesh.pfs_status(&bob.key).await.unwrap();
        let bob_holds = bob.mesh.pfs_status(&alice.key).await.unwrap();
        let active = |status: &PfsStatus| matches!(status, PfsStatus::Active { .. });
        let inactive = |status: &PfsStatus| matches!(status, PfsStatus::Inactive);
        let done = if held {
            active(&alice_holds) && active(&bob_holds)
        } else {
            inactive(&alice_holds) && inactive(&bob_holds)
        };
        if done {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "forward secrecy held: {alice_holds:?} and {bob_holds:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The chat with a saved peer who prefers forward secrecy shows it at once,
/// but a session is asked for only once something is said to them, which
/// waits for it and goes under it; both boards then hold it. It ends when
/// they no longer prefer one. Only what was sent while the chat showed
/// forward secrecy says it went under it.
#[tokio::test(flavor = "current_thread")]
async fn forward_secrecy_is_held_with_a_peer_who_prefers_it() {
    LocalSet::new()
        .run_until(async {
            let network = SimulatedNetwork::new();
            let near = network.add_radio_with_config(255, 20);
            let far = network.add_radio_with_config(255, 20);
            network.connect_bidirectional(near.id(), far.id());
            let alice = board(near, [0x11; 32]).await;
            let bob = board(far, [0x22; 32]).await;

            // Bob's node answers a session request only from a peer its
            // MAC holds as a contact.
            bob.mesh.peer(alice.key).await.unwrap();
            phone_inserts(&alice.sim, prop::DEV_PEERS, &bob.key.0);
            alice.node.pump();
            let peers = alice.node.peers();
            let peer = peers[0].id;
            let chat = alice
                .node
                .direct_chat(&address(&bob.key), "Bob", &alice.node.avatar())
                .unwrap();
            let shown = || alice.node.chat(chat.id).unwrap().forward_secret;
            let say = async |text| {
                let sent = alice.node.send(chat.id, text, None, shown()).unwrap();
                until("the message was not delivered", || {
                    alice.node.message(chat.id, sent.id).unwrap().delivery == Delivery::Delivered
                })
                .await;
                sent.id
            };
            let secret = |id| alice.node.message(chat.id, id).unwrap().forward_secret;

            let before = say("Leaving now").await;
            assert!(!secret(before));

            alice.node.set_forward_secrecy(peer, true);
            assert!(shown(), "the chat shows it at once");
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert!(
                matches!(
                    alice.mesh.pfs_status(&bob.key).await.unwrap(),
                    PfsStatus::Inactive
                ),
                "preferring one asks for nothing"
            );
            let opening = say("On the trail").await;
            assert!(secret(opening), "it waited for the session");
            // Each board keeps the public half of the session, to know it
            // again should a reboot lose the rest.
            let kept =
                |board: &Board| PfsSessionRecord::decode_all(&board.node.forward_secrecy_records());
            until("the session was not kept", || {
                kept(&alice).len() == 1 && kept(&bob).len() == 1
            })
            .await;
            assert_eq!(kept(&alice)[0].peer, bob.key);
            assert_eq!(kept(&bob)[0].peer, alice.key);
            let during = say("Meet at the ridge").await;
            assert!(secret(during));
            // Bob holds the session once Alice acknowledges his response
            // or sends her first frame under it.
            until_secrecy(&alice, &bob, true).await;

            alice.node.set_forward_secrecy(peer, false);
            assert!(!shown(), "the chat shows the session ended at once");
            until_secrecy(&alice, &bob, false).await;
            until("the ended session was still kept", || {
                kept(&alice).is_empty() && kept(&bob).is_empty()
            })
            .await;
            let after = say("Almost there").await;
            assert!(!secret(after));
            assert!(!secret(before) && secret(during), "each keeps its own");
        })
        .await;
}

/// What is said under a session with forward secrecy lands in the same
/// chat as what was said before it, on both ends: the session's addresses
/// are its own, but the people in it are not new.
#[tokio::test(flavor = "current_thread")]
async fn what_is_said_under_forward_secrecy_lands_in_the_same_chat() {
    LocalSet::new()
        .run_until(async {
            let network = SimulatedNetwork::new();
            let near = network.add_radio_with_config(255, 20);
            let far = network.add_radio_with_config(255, 20);
            network.connect_bidirectional(near.id(), far.id());
            let alice = board(near, [0x11; 32]).await;
            let bob = board(far, [0x22; 32]).await;
            // Bob has Alice's chat open: what she says is no request.
            open_chat_with(&bob, &alice);

            // Bob's node answers a session request only from a peer its
            // MAC holds as a contact.
            bob.mesh.peer(alice.key).await.unwrap();
            phone_inserts(&alice.sim, prop::DEV_PEERS, &bob.key.0);
            alice.node.pump();
            let peers = alice.node.peers();
            let peer = peers[0].id;
            let chat = alice
                .node
                .direct_chat(&address(&bob.key), "Bob", &alice.node.avatar())
                .unwrap();
            while bob.node.next_event().is_some() {}

            // Says `text` from `from` in `chat` and returns the chat it
            // arrives in at `to`.
            let say = async |from: &Board, to: &Board, chat, text| {
                let secret = from.node.chat(chat).unwrap().forward_secret;
                let sent = from.node.send(chat, text, None, secret).unwrap();
                let mut arrived = None;
                until("the message did not arrive", || {
                    while let Some(event) = to.node.next_event() {
                        if let NodeEvent::Arrived { chat, message } = event
                            && &*to.node.message(chat, message).unwrap().text == text
                        {
                            arrived = Some(chat);
                        }
                    }
                    arrived.is_some()
                        && from.node.message(chat, sent.id).unwrap().delivery == Delivery::Delivered
                })
                .await;
                arrived.unwrap()
            };

            let bobs_chat = say(&alice, &bob, chat.id, "Leaving now").await;
            // Alice saved Bob; Bob did not save Alice.
            assert_eq!(alice.node.chat_peer(chat.id), Some(peer));
            assert_eq!(bob.node.chat_peer(bobs_chat), None);
            let alice_to_bob = bob.node.chat_member(bobs_chat).unwrap();
            assert_eq!(
                alice_to_bob.address.as_deref(),
                Some(address(&alice.key).as_str())
            );
            assert!(!alice_to_bob.saved);
            assert!(alice.node.chat_member(chat.id).unwrap().saved);

            alice.node.set_forward_secrecy(peer, true);
            assert_eq!(say(&alice, &bob, chat.id, "On the trail").await, bobs_chat);
            until("the chat does not show the session", || {
                alice.node.chat(chat.id).unwrap().forward_secret
            })
            .await;
            assert_eq!(
                say(&alice, &bob, chat.id, "Meet at the ridge").await,
                bobs_chat
            );
            // Alice confirms the session to Bob.
            until_secrecy(&alice, &bob, true).await;
            assert_eq!(say(&bob, &alice, bobs_chat, "On my way").await, chat.id);

            // Each side's details say which messages had forward secrecy.
            let secrecy = |board: &Board, chat| {
                (0..board.node.rows(chat))
                    .filter_map(|row| board.node.row_message(chat, row))
                    .map(|m| {
                        let details = board.node.details(chat, m.id).unwrap();
                        (m.text.to_string(), details.forward_secret)
                    })
                    .collect::<Vec<_>>()
            };
            let expected = [
                ("Leaving now".to_string(), false),
                ("On the trail".to_string(), true),
                ("Meet at the ridge".to_string(), true),
                ("On my way".to_string(), true),
            ];
            assert_eq!(secrecy(&alice, chat.id), expected);
            assert_eq!(secrecy(&bob, bobs_chat), expected);
        })
        .await;
}

/// A message on its way under a session with forward secrecy when the peer
/// ends the session goes again under a new one, asked for at once, and
/// is delivered as it was sent: under forward secrecy, and once.
#[tokio::test(flavor = "current_thread")]
async fn a_message_caught_by_the_peer_ending_the_session_goes_under_a_new_one() {
    LocalSet::new()
        .run_until(async {
            let network = SimulatedNetwork::new();
            let near = network.add_radio_with_config(255, 20);
            let far = network.add_radio_with_config(255, 20);
            let (near_id, far_id) = (near.id(), far.id());
            network.connect_bidirectional(near_id, far_id);
            let alice = board(near, [0x11; 32]).await;
            let bob = board(far, [0x22; 32]).await;
            // Bob has Alice's chat open: what she says is no request.
            open_chat_with(&bob, &alice);

            bob.mesh.peer(alice.key).await.unwrap();
            phone_inserts(&alice.sim, prop::DEV_PEERS, &bob.key.0);
            alice.node.pump();
            let peer = alice.node.peers()[0].id;
            let chat = alice
                .node
                .direct_chat(&address(&bob.key), "Bob", &alice.node.avatar())
                .unwrap();
            let shown = || alice.node.chat(chat.id).unwrap().forward_secret;
            alice.node.set_forward_secrecy(peer, true);
            let first = alice
                .node
                .send(chat.id, "Leaving now", None, shown())
                .unwrap();
            until("the first message was not delivered", || {
                alice.node.message(chat.id, first.id).unwrap().delivery == Delivery::Delivered
            })
            .await;
            until("the chat does not show the session", shown).await;
            until_secrecy(&alice, &bob, true).await;
            while bob.node.next_event().is_some() {}

            // Bob misses Alice's next message, which stays on its way, and
            // ends the session; Alice hears him again as he does.
            network.disconnect(near_id, far_id);
            let caught = alice
                .node
                .send(chat.id, "Meet at the ridge", None, true)
                .unwrap();
            until("the message never went out", || {
                alice.node.message(chat.id, caught.id).unwrap().delivery != Delivery::Sending
            })
            .await;
            let session = || async {
                match alice.mesh.pfs_status(&bob.key).await.unwrap() {
                    PfsStatus::Active { peer_ephemeral, .. } => Some(peer_ephemeral),
                    _ => None,
                }
            };
            let ended = session().await.unwrap();
            let options = umsh::mac::SendOptions::default().with_ack_requested(true);
            bob.mesh.end_pfs(&alice.key, &options).await.unwrap();
            network.connect(near_id, far_id);

            let mut arrivals = 0;
            let mut failed = false;
            until("the message was not delivered", || {
                while let Some(event) = bob.node.next_event() {
                    if let NodeEvent::Arrived { chat, message } = event
                        && &*bob.node.message(chat, message).unwrap().text == "Meet at the ridge"
                    {
                        arrivals += 1;
                    }
                }
                let delivery = alice.node.message(chat.id, caught.id).unwrap().delivery;
                failed |= delivery.failed();
                arrivals > 0 && delivery == Delivery::Delivered
            })
            .await;
            assert!(!failed, "it waited for a new session rather than failing");
            let new = session().await.expect("a session is held again");
            assert_ne!(new, ended, "under a new session");
            assert!(shown(), "the chat shows the new session");
            assert!(
                alice
                    .node
                    .message(chat.id, caught.id)
                    .unwrap()
                    .forward_secret
            );
            assert_eq!(arrivals, 1);
        })
        .await;
}

/// When the peer asks for a new session in place of the one held, as it
/// does once its half of the old one lapses, what is said next still goes
/// under forward secrecy and is delivered, though the peer has nothing to
/// say.
#[tokio::test(flavor = "current_thread")]
async fn a_message_after_the_peer_replaces_the_session_is_delivered() {
    LocalSet::new()
        .run_until(async {
            let network = SimulatedNetwork::new();
            let near = network.add_radio_with_config(255, 20);
            let far = network.add_radio_with_config(255, 20);
            network.connect_bidirectional(near.id(), far.id());
            let alice = board(near, [0x11; 32]).await;
            let bob = board(far, [0x22; 32]).await;

            bob.mesh.peer(alice.key).await.unwrap();
            phone_inserts(&alice.sim, prop::DEV_PEERS, &bob.key.0);
            alice.node.pump();
            let peer = alice.node.peers()[0].id;
            let chat = alice
                .node
                .direct_chat(&address(&bob.key), "Bob", &alice.node.avatar())
                .unwrap();
            let shown = || alice.node.chat(chat.id).unwrap().forward_secret;
            alice.node.set_forward_secrecy(peer, true);
            let first = alice
                .node
                .send(chat.id, "Leaving now", None, shown())
                .unwrap();
            until("the first message was not delivered", || {
                alice.node.message(chat.id, first.id).unwrap().delivery == Delivery::Delivered
            })
            .await;
            until("the chat does not show the session", shown).await;
            until_secrecy(&alice, &bob, true).await;
            let session = |board: &Board, peer: PublicKey| {
                let mesh = board.mesh.clone();
                async move {
                    match mesh.pfs_status(&peer).await.unwrap() {
                        PfsStatus::Active { peer_ephemeral, .. } => Some(peer_ephemeral),
                        _ => None,
                    }
                }
            };
            let old = session(&bob, alice.key).await.unwrap();

            let options = umsh::mac::SendOptions::default().with_ack_requested(true);
            bob.mesh
                .request_pfs(&alice.key, 60, &options)
                .await
                .unwrap();
            let deadline = Instant::now() + PATIENCE;
            while session(&bob, alice.key).await.is_none_or(|key| key == old) {
                assert!(Instant::now() < deadline, "Bob never held the new session");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }

            let secret = shown();
            let next = alice
                .node
                .send(chat.id, "Meet at the ridge", None, secret)
                .unwrap();
            until(
                "the message after the new session was not delivered",
                || alice.node.message(chat.id, next.id).unwrap().delivery == Delivery::Delivered,
            )
            .await;
            assert!(
                alice.node.message(chat.id, next.id).unwrap().forward_secret,
                "it went under the new session"
            );
            until_secrecy(&alice, &bob, true).await;
            assert!(shown(), "the chat shows the new session");
        })
        .await;
}

/// A message I delete is gone for everyone: a stand-in takes its place on
/// both sides.
#[tokio::test(flavor = "current_thread")]
async fn a_message_i_delete_is_deleted_for_my_peer_too() {
    LocalSet::new()
        .run_until(async {
            let network = SimulatedNetwork::new();
            let near = network.add_radio_with_config(255, 20);
            let far = network.add_radio_with_config(255, 20);
            network.connect_bidirectional(near.id(), far.id());
            let alice = board(near, [0x11; 32]).await;
            let bob = board(far, [0x22; 32]).await;
            let chat = alice
                .node
                .direct_chat(&address(&bob.key), "Bob", &alice.node.avatar())
                .unwrap();
            while bob.node.next_event().is_some() {}

            let sent = alice
                .node
                .send(chat.id, "Wrong ridge", None, false)
                .unwrap();
            let mut arrived = None;
            until("the message did not arrive", || {
                while let Some(event) = bob.node.next_event() {
                    if let NodeEvent::Arrived { chat, message } = event {
                        arrived = Some((chat, message));
                    }
                }
                arrived.is_some()
            })
            .await;
            let (bobs_chat, theirs) = arrived.unwrap();

            alice.node.delete_message(chat.id, sent.id);
            assert!(alice.node.message(chat.id, sent.id).unwrap().deleted);
            until("the deletion did not arrive", || {
                while bob.node.next_event().is_some() {}
                bob.node
                    .message(bobs_chat, theirs)
                    .is_some_and(|m| m.deleted)
            })
            .await;
        })
        .await;
}

/// A message I edit changes for my peer too, and is delivered again as
/// edited.
#[tokio::test(flavor = "current_thread")]
async fn a_message_i_edit_is_edited_for_my_peer_too() {
    LocalSet::new()
        .run_until(async {
            let network = SimulatedNetwork::new();
            let near = network.add_radio_with_config(255, 20);
            let far = network.add_radio_with_config(255, 20);
            network.connect_bidirectional(near.id(), far.id());
            let alice = board(near, [0x11; 32]).await;
            let bob = board(far, [0x22; 32]).await;
            let chat = alice
                .node
                .direct_chat(&address(&bob.key), "Bob", &alice.node.avatar())
                .unwrap();
            while bob.node.next_event().is_some() {}

            let sent = alice.node.send(chat.id, "ETA 20 min", None, false).unwrap();
            let mut arrived = None;
            until("the message was not delivered", || {
                while let Some(event) = bob.node.next_event() {
                    if let NodeEvent::Arrived { chat, message } = event {
                        arrived = Some((chat, message));
                    }
                }
                while alice.node.next_event().is_some() {}
                let delivery = alice.node.message(chat.id, sent.id).unwrap().delivery;
                arrived.is_some() && delivery == Delivery::Delivered
            })
            .await;
            let (bobs_chat, theirs) = arrived.unwrap();

            assert!(
                alice
                    .node
                    .edit_message(chat.id, sent.id, "ETA 35 min", false)
            );
            let edited = alice.node.message(chat.id, sent.id).unwrap();
            assert!(edited.edited);
            assert_ne!(edited.delivery, Delivery::Delivered);
            until("the edit was not delivered", || {
                while bob.node.next_event().is_some() {}
                while alice.node.next_event().is_some() {}
                let delivery = alice.node.message(chat.id, sent.id).unwrap().delivery;
                bob.node
                    .message(bobs_chat, theirs)
                    .is_some_and(|m| m.edited && &*m.text == "ETA 35 min")
                    && delivery == Delivery::Delivered
            })
            .await;
        })
        .await;
}

/// A deleted chat is gone with its messages, and what its peer says next
/// starts a new one holding only that.
#[tokio::test(flavor = "current_thread")]
async fn a_deleted_chat_starts_over_with_the_next_message() {
    LocalSet::new()
        .run_until(async {
            let network = SimulatedNetwork::new();
            let near = network.add_radio_with_config(255, 20);
            let far = network.add_radio_with_config(255, 20);
            network.connect_bidirectional(near.id(), far.id());
            let alice = board(near, [0x11; 32]).await;
            let bob = board(far, [0x22; 32]).await;
            // Bob has Alice's chat open: what she says is no request.
            open_chat_with(&bob, &alice);
            let chat = alice
                .node
                .direct_chat(&address(&bob.key), "Bob", &alice.node.avatar())
                .unwrap();
            while bob.node.next_event().is_some() {}

            let say = async |text| {
                let sent = alice.node.send(chat.id, text, None, false).unwrap();
                let mut arrived = None;
                until("the message did not arrive", || {
                    while let Some(event) = bob.node.next_event() {
                        if let NodeEvent::Arrived { chat, .. } = event {
                            arrived = Some(chat);
                        }
                    }
                    arrived.is_some()
                        && alice.node.message(chat.id, sent.id).unwrap().delivery
                            == Delivery::Delivered
                })
                .await;
                arrived.unwrap()
            };

            let first = say("Leaving now").await;
            bob.node.delete_chat(first);
            let mut removed = false;
            while let Some(event) = bob.node.next_event() {
                removed |= event == NodeEvent::ChatRemoved(first);
            }
            assert!(removed);
            assert!(bob.node.chat(first).is_none());

            let second = say("Meet at the ridge").await;
            assert_eq!(bob.node.rows(second), 1);
            let message = bob.node.row_message(second, 0).unwrap();
            assert_eq!(&*message.text, "Meet at the ridge");
        })
        .await;
}

/// What Add peer on `board` shows now, with the device's answers taken in.
fn meet(board: &Board) -> MeetState {
    board.node.pump();
    let mut state = MeetState::new();
    board.node.meet(&mut state);
    state
}

/// Names `board`'s device `name`.
fn named(board: &Board, name: &str) {
    board.node.set_name(name);
    board.node.pump();
    while board.node.next_event().is_some() {}
}

/// Two boards in range of each other and of a third radio that only
/// listens, named Alice and Bob, both on Add peer, each listing the other.
async fn on_nearby() -> (Board, Board, Tap, NearbyDevice, NearbyDevice) {
    let network = SimulatedNetwork::new();
    let near = network.add_radio_with_config(255, 20);
    let far = network.add_radio_with_config(255, 20);
    let tap = network.add_radio_with_config(255, 20);
    network.connect_bidirectional(near.id(), far.id());
    network.connect(near.id(), tap.id());
    network.connect(far.id(), tap.id());
    let alice = board(near, [0x11; 32]).await;
    let bob = board(far, [0x22; 32]).await;
    named(&alice, "Alice");
    named(&bob, "Bob");
    // Of two devices of one model with colors alike, one draws a new key,
    // and a row read just before then names a key gone. Two models never
    // do.
    alice.node.set_model(models::LILYGO_T_LORA_PAGER);
    bob.node.set_model(models::LILYGO_T_DECK);
    alice.node.open_meet();
    bob.node.open_meet();
    let mut listed = (None, None);
    until("the boards did not list each other", || {
        listed = (
            meet(&alice).devices.first().copied(),
            meet(&bob).devices.first().copied(),
        );
        listed.0.is_some() && listed.1.is_some()
    })
    .await;
    let (bob_listed, alice_listed) = (listed.0.unwrap(), listed.1.unwrap());
    (alice, bob, Tap(tap, Vec::new()), bob_listed, alice_listed)
}

/// A radio that keeps every frame it hears.
struct Tap(SimulatedRadio, Vec<Vec<u8>>);

impl Tap {
    /// Takes in what reached the tap, and returns whether any of it
    /// carries `key`.
    fn heard(&mut self, key: &PublicKey) -> bool {
        use std::task::{Context, Poll, Waker};
        use umsh::hal::Radio as _;

        let mut buf = [0u8; 255];
        let mut cx = Context::from_waker(Waker::noop());
        while let Poll::Ready(Ok(rx)) = self.0.poll_receive(&mut cx, &mut buf) {
            self.1.push(buf[..rx.len].to_vec());
        }
        self.1
            .iter()
            .any(|frame| frame.windows(key.0.len()).any(|window| window == key.0))
    }
}

/// The first device `board` lists as asking it.
fn asker(board: &Board) -> Option<NearbyDevice> {
    meet(board)
        .devices
        .iter()
        .find(|device| device.asks)
        .copied()
}

/// Alice asks Bob, Bob agrees, and both come to the same code.
async fn comparing(alice: &Board, bob: &Board, bob_listed: NearbyDevice) -> u32 {
    assert!(alice.node.ask_to_exchange(bob_listed.id));
    let mut asking = None;
    until("Bob was not asked", || {
        asking = asker(bob);
        asking.is_some()
    })
    .await;
    assert!(bob.node.ask_to_exchange(asking.unwrap().id));
    let code = |board: &Board| match meet(board).exchange {
        Exchange::Comparing { code, .. } => Some(code),
        _ => None,
    };
    let mut codes = (None, None);
    until("the codes did not show", || {
        codes = (code(alice), code(bob));
        codes.0.is_some() && codes.1.is_some()
    })
    .await;
    assert_eq!(codes.0, codes.1);
    codes.0.unwrap()
}

async fn until_exchanged(board: &Board) -> Member {
    let mut member = None;
    until("the contacts did not cross", || {
        if let Exchange::Exchanged(theirs) = meet(board).exchange {
            member = Some(theirs);
        }
        member.is_some()
    })
    .await;
    member.unwrap()
}

/// Once both holders find the codes the same, each board holds the
/// other's address and name, and neither has saved anything.
#[tokio::test(flavor = "current_thread")]
async fn contacts_are_exchanged_after_both_confirm() {
    LocalSet::new()
        .run_until(async {
            let (alice, bob, _tap, bob_listed, alice_listed) = on_nearby().await;
            assert_eq!(bob_listed.model, models::LILYGO_T_DECK);
            assert_eq!(alice_listed.model, models::LILYGO_T_LORA_PAGER);
            comparing(&alice, &bob, bob_listed).await;
            alice.node.confirm_code(true);
            bob.node.confirm_code(true);

            let at_alice = until_exchanged(&alice).await;
            let at_bob = until_exchanged(&bob).await;
            assert_eq!(at_alice.address.as_deref(), Some(&*address(&bob.key)));
            assert_eq!(at_alice.sender.name.as_str(), "Bob");
            assert!(!at_alice.saved);
            assert_eq!(at_bob.address.as_deref(), Some(&*address(&alice.key)));
            assert_eq!(at_bob.sender.name.as_str(), "Alice");
            assert!(!at_bob.saved);
            for board in [&alice, &bob] {
                let peers = board.node.peers();
                assert!(peers.is_empty());
            }
        })
        .await;
}

/// A confirmed exchange replaces what a board kept of the other node,
/// whatever the session frame that carried it: the contact is the user's
/// own act, not an advertisement whose age matters.
#[tokio::test(flavor = "current_thread")]
async fn an_exchanged_contact_replaces_what_was_kept() {
    LocalSet::new()
        .run_until(async {
            let (alice, bob, _tap, bob_listed, _) = on_nearby().await;
            alice.node.arrive(task::Arrival::Identity {
                key: bob.key,
                identity: NodeIdentityPayload::from_bytes(&[
                    NodeRole::Chat.as_byte(),
                    NodeCapabilities::TEXT_MESSAGES.bits(),
                    5,
                    b'B',
                    b'o',
                    b'b',
                    b'b',
                    b'y',
                ])
                .unwrap(),
                payload: Vec::new(),
                update: IdentityUpdate::Replace,
                rx: RxSummary::default(),
            });
            comparing(&alice, &bob, bob_listed).await;
            alice.node.confirm_code(true);
            bob.node.confirm_code(true);
            let at_alice = until_exchanged(&alice).await;
            assert_eq!(at_alice.sender.name.as_str(), "Bob");
        })
        .await;
}

/// No frame carries a board's long-term key until its holder presses Same.
#[tokio::test(flavor = "current_thread")]
async fn nothing_long_term_is_sent_before_its_own_same() {
    LocalSet::new()
        .run_until(async {
            let (alice, bob, mut tap, bob_listed, _) = on_nearby().await;
            comparing(&alice, &bob, bob_listed).await;
            alice.node.confirm_code(true);
            // Alice's contact is on its way: give it time to air.
            tokio::time::sleep(Duration::from_millis(500)).await;
            assert!(!tap.heard(&alice.key));
            assert!(!tap.heard(&bob.key));
            assert!(matches!(
                meet(&alice).exchange,
                Exchange::Comparing { sent: true, .. }
            ));
            bob.node.confirm_code(true);
            until_exchanged(&alice).await;
            until_exchanged(&bob).await;
            assert!(!tap.heard(&alice.key));
            assert!(!tap.heard(&bob.key));
        })
        .await;
}

/// A holder who finds the codes different ends the exchange for both, and
/// what the other side sent is dropped.
#[tokio::test(flavor = "current_thread")]
async fn different_after_one_same_discards_the_identity() {
    LocalSet::new()
        .run_until(async {
            let (alice, bob, _tap, bob_listed, _) = on_nearby().await;
            comparing(&alice, &bob, bob_listed).await;
            alice.node.confirm_code(true);
            tokio::time::sleep(Duration::from_millis(500)).await;
            bob.node.confirm_code(false);
            until("the exchange did not end for both", || {
                [&alice, &bob]
                    .iter()
                    .all(|board| meet(board).exchange == Exchange::Ended(ExchangeEnd::Different))
            })
            .await;
            let known = bob.node.known_member(&address(&alice.key)).unwrap();
            assert_ne!(known.sender.name.as_str(), "Alice");
        })
        .await;
}

/// Not now ends the ask at the asker, which stays on Nearby under the
/// same key, and leaves the declining board with nothing more to answer.
#[tokio::test(flavor = "current_thread")]
async fn not_now_ends_the_ask_and_keeps_the_session() {
    LocalSet::new()
        .run_until(async {
            let (alice, bob, _tap, bob_listed, _) = on_nearby().await;
            let color = meet(&alice).own_color;
            assert!(alice.node.ask_to_exchange(bob_listed.id));
            let mut asking = None;
            until("Bob was not asked", || {
                asking = asker(&bob);
                asking.is_some()
            })
            .await;
            assert!(bob.node.decline_ask(asking.unwrap().id));
            assert_eq!(meet(&bob).exchange, Exchange::Idle);
            assert!(asker(&bob).is_none());
            let mut ended = None;
            until("Alice did not hear Not now", || {
                ended = meet(&alice).ask_end;
                ended.is_some()
            })
            .await;
            let ended = ended.unwrap();
            assert_eq!(ended.reason, ExchangeEnd::NotNow);
            assert_eq!(ended.device.id, bob_listed.id);
            let state = meet(&alice);
            assert_eq!(state.exchange, Exchange::Idle);
            assert_eq!(state.own_color, color);
            assert_eq!(meet(&bob).exchange, Exchange::Idle);
        })
        .await;
}

/// Withdrawing our ask keeps our color, and the board asked stops listing
/// us as asking.
#[tokio::test(flavor = "current_thread")]
async fn a_withdrawn_ask_stops_asking_and_keeps_the_session() {
    LocalSet::new()
        .run_until(async {
            let (alice, bob, _tap, bob_listed, _) = on_nearby().await;
            let color = meet(&alice).own_color;
            assert!(alice.node.ask_to_exchange(bob_listed.id));
            until("Bob was not asked", || asker(&bob).is_some()).await;
            assert!(alice.node.withdraw_ask());
            assert!(!alice.node.withdraw_ask());
            let state = meet(&alice);
            assert_eq!(state.exchange, Exchange::Idle);
            assert_eq!(state.own_color, color);
            until("Bob still lists Alice as asking", || asker(&bob).is_none()).await;
            assert_eq!(meet(&bob).exchange, Exchange::Idle);
        })
        .await;
}

/// Two boards ask a third at once: it lists both as asking, accepting one
/// begins that exchange, and the other's ask ends Busy.
#[tokio::test(flavor = "current_thread")]
async fn two_askers_and_one_accepted() {
    LocalSet::new()
        .run_until(async {
            let network = SimulatedNetwork::new();
            let radios = [
                network.add_radio_with_config(255, 20),
                network.add_radio_with_config(255, 20),
                network.add_radio_with_config(255, 20),
            ];
            for (a, b) in [(0, 1), (0, 2), (1, 2)] {
                network.connect_bidirectional(radios[a].id(), radios[b].id());
            }
            let [near, middle, far] = radios;
            let alice = board(near, [0x11; 32]).await;
            let bob = board(middle, [0x22; 32]).await;
            let carol = board(far, [0x33; 32]).await;
            named(&alice, "Alice");
            named(&bob, "Bob");
            named(&carol, "Carol");
            alice.node.set_model(models::LILYGO_T_LORA_PAGER);
            bob.node.set_model(models::LILYGO_T_DECK);
            carol.node.set_model(models::LILYGO_T_BEAM_SUPREME);
            for board in [&alice, &bob, &carol] {
                board.node.open_meet();
            }
            let model_of = |board: &Board, model: u16| {
                meet(board)
                    .devices
                    .iter()
                    .find(|device| device.model == model)
                    .copied()
            };
            let mut listed = (None, None, None);
            until("the boards did not list each other", || {
                listed = (
                    model_of(&alice, models::LILYGO_T_BEAM_SUPREME),
                    model_of(&bob, models::LILYGO_T_BEAM_SUPREME),
                    model_of(&carol, models::LILYGO_T_LORA_PAGER)
                        .and(model_of(&carol, models::LILYGO_T_DECK)),
                );
                listed.0.is_some() && listed.1.is_some() && listed.2.is_some()
            })
            .await;
            assert!(alice.node.ask_to_exchange(listed.0.unwrap().id));
            assert!(bob.node.ask_to_exchange(listed.1.unwrap().id));
            until("Carol was not asked by both", || {
                meet(&carol).devices.iter().filter(|d| d.asks).count() == 2
            })
            .await;
            assert_eq!(meet(&carol).exchange, Exchange::Idle);
            let alice_at_carol = model_of(&carol, models::LILYGO_T_LORA_PAGER).unwrap();
            assert!(carol.node.ask_to_exchange(alice_at_carol.id));
            let bob_color = meet(&bob).own_color;
            let mut ended = None;
            until("Bob's ask did not end", || {
                ended = meet(&bob).ask_end;
                ended.is_some()
            })
            .await;
            assert_eq!(ended.unwrap().reason, ExchangeEnd::Busy);
            let state = meet(&bob);
            assert_eq!(state.exchange, Exchange::Idle);
            assert_eq!(state.own_color, bob_color);
            until("Alice and Carol did not reach the codes", || {
                [&alice, &carol]
                    .iter()
                    .all(|board| matches!(meet(board).exchange, Exchange::Comparing { .. }))
            })
            .await;
            assert!(!meet(&carol).devices.iter().any(|device| device.asks));
        })
        .await;
}

/// Leaving Add peer mid-exchange ends it for the other side too.
#[tokio::test(flavor = "current_thread")]
async fn leaving_cancels() {
    LocalSet::new()
        .run_until(async {
            let (alice, bob, _tap, bob_listed, _) = on_nearby().await;
            comparing(&alice, &bob, bob_listed).await;
            alice.node.close_meet();
            assert_eq!(meet(&alice).exchange, Exchange::Closed);
            until("Bob did not hear Alice leave", || {
                meet(&bob).exchange == Exchange::Ended(ExchangeEnd::Left)
            })
            .await;
        })
        .await;
}

/// Each attempt draws a key of its own: opening Add peer again after an
/// exchange ends shows a new color, and the boards list each other anew.
#[tokio::test(flavor = "current_thread")]
async fn try_again_uses_a_fresh_session() {
    LocalSet::new()
        .run_until(async {
            let (alice, bob, _tap, bob_listed, _) = on_nearby().await;
            let before = meet(&alice).own_color;
            let first = comparing(&alice, &bob, bob_listed).await;
            alice.node.confirm_code(false);
            until("the exchange did not end", || {
                meet(&bob).exchange == Exchange::Ended(ExchangeEnd::Different)
            })
            .await;
            alice.node.open_meet();
            bob.node.open_meet();
            let mut listed = None;
            until("the boards did not list each other again", || {
                let state = meet(&alice);
                listed = state.devices.first().copied();
                state.exchange == Exchange::Idle
                    && listed.is_some()
                    && !meet(&bob).devices.is_empty()
            })
            .await;
            let again = comparing(&alice, &bob, listed.unwrap()).await;
            // A new pair of keys and nonces: the colors and the code are
            // drawn anew, and match only by chance.
            assert!(meet(&alice).own_color != before || again != first);
        })
        .await;
}

/// A message to a peer two hops away says the repeater between carried it,
/// then that it was delivered; its details list the repeater.
#[tokio::test(flavor = "current_thread")]
async fn a_direct_message_names_the_repeater_that_carried_it() {
    LocalSet::new()
        .run_until(async {
            let network = SimulatedNetwork::new();
            let near = network.add_radio_with_config(255, 20);
            let middle = network.add_radio_with_config(255, 20);
            let far = network.add_radio_with_config(255, 20);
            network.connect_bidirectional(near.id(), middle.id());
            network.connect_bidirectional(middle.id(), far.id());
            let alice = board(near, [0x11; 32]).await;
            let ridge = repeater(middle, [0x33; 32]).await;
            let bob = board(far, [0x22; 32]).await;

            let chat = alice
                .node
                .direct_chat(&address(&bob.key), "Bob", &alice.node.avatar())
                .unwrap();
            let sent = alice
                .node
                .send(chat.id, "Meet at the ridge", None, false)
                .unwrap();
            let mut carried = None;
            until("the message was not delivered", || {
                let (delivery, via) = how_sent(&alice, chat.id, sent.id);
                carried = carried.take().or(via);
                delivery == Delivery::Delivered
            })
            .await;
            let carried = carried.expect("the repeater was heard carrying it");
            assert_eq!(carried.count, 1);
            let details = alice.node.details(chat.id, sent.id).unwrap();
            assert_eq!(details.repeaters.len() + usize::from(details.anonymous), 1);
            if let Some(named) = details.repeaters.first() {
                assert_eq!(named.hint, [ridge.0[0], ridge.0[1]]);
                assert_eq!(named.address, None, "the repeater is not known yet");
                assert_eq!(carried.lead.as_deref(), Some(&*named.name));
            }
        })
        .await;
}

/// Makes `board` answer who it is, as a device node does, under `name`.
fn answering(board: &Board, name: &str) {
    board.mesh.enable_identity_responder_default(
        umsh::node::NodeIdentityProfile::new(
            board.key,
            NodeRole::Chat,
            NodeCapabilities::TEXT_MESSAGES,
        )
        .with_name(name),
    );
}

/// Whether `board` has heard who `peer` is, by the name `name`.
fn knows(board: &Board, peer: &Board, name: &str) -> bool {
    board
        .node
        .known_member(&address(&peer.key))
        .is_some_and(|member| member.sender.name.as_str() == name)
}

/// Holds `route` to `peer` on `board`'s device node, registering `peer`.
async fn hold(board: &Board, peer: &PublicKey, route: umsh_mac::CachedRoute) {
    assert!(board.mesh.peer(*peer).await.is_ok());
    assert!(board.mesh.hold_peer_route(peer, route, 0, 60_000).await);
}

/// A node a distant repeater lists is asked who it is down the route held
/// to that repeater, then on through it, never flooded: with a flood held
/// to the repeater nothing is asked, and with a source route the node
/// answers.
#[tokio::test(flavor = "current_thread")]
async fn a_node_a_distant_repeater_lists_is_asked_by_way_of_the_route_to_it() {
    LocalSet::new()
        .run_until(async {
            let network = SimulatedNetwork::new();
            let radios: Vec<_> = (0..5)
                .map(|_| network.add_radio_with_config(255, 20))
                .collect();
            for pair in radios.windows(2) {
                network.connect_bidirectional(pair[0].id(), pair[1].id());
            }
            let mut radios = radios.into_iter();
            let alice = board(radios.next().unwrap(), [0x11; 32]).await;
            let ridge = repeater(radios.next().unwrap(), [0x33; 32]).await;
            let saddle = repeater(radios.next().unwrap(), [0x44; 32]).await;
            let summit = repeater(radios.next().unwrap(), [0x55; 32]).await;
            let bob = board(radios.next().unwrap(), [0x22; 32]).await;
            answering(&bob, "Bob");
            let bob_hint = bob.key.repeater_hint().0;

            // A flood names no repeaters to steer by.
            let flood = umsh_mac::CachedRoute::Flood {
                flood_hops: 2,
                regions: umsh_core::RegionList::new(),
            };
            hold(&alice, &summit, flood).await;
            alice.node.identify_neighbor(&address(&summit), bob_hint);
            tokio::time::sleep(Duration::from_secs(2)).await;
            assert!(!knows(&alice, &bob, "Bob"), "asked by flood");

            let source = [ridge.repeater_hint(), saddle.repeater_hint()];
            let source = umsh_mac::CachedRoute::Source(source.into_iter().collect());
            hold(&alice, &summit, source).await;
            alice.node.identify_neighbor(&address(&summit), bob_hint);
            until("the node past the repeater never answered", || {
                knows(&alice, &bob, "Bob")
            })
            .await;
        })
        .await;
}

/// A repeater heard off its own transmitter, its flood having spent no
/// budget, is in direct range: a node it lists is asked through it alone.
#[tokio::test(flavor = "current_thread")]
async fn a_node_a_repeater_in_range_lists_is_asked_through_it_alone() {
    LocalSet::new()
        .run_until(async {
            let network = SimulatedNetwork::new();
            let near = network.add_radio_with_config(255, 20);
            let middle = network.add_radio_with_config(255, 20);
            let far = network.add_radio_with_config(255, 20);
            network.connect_bidirectional(near.id(), middle.id());
            network.connect_bidirectional(middle.id(), far.id());
            let alice = board(near, [0x11; 32]).await;
            let ridge = repeater(middle, [0x33; 32]).await;
            let bob = board(far, [0x22; 32]).await;
            answering(&bob, "Bob");

            let heard = umsh_mac::CachedRoute::Flood {
                flood_hops: 0,
                regions: umsh_core::RegionList::new(),
            };
            hold(&alice, &ridge, heard).await;
            alice
                .node
                .identify_neighbor(&address(&ridge), bob.key.repeater_hint().0);
            until("the node past the repeater never answered", || {
                knows(&alice, &bob, "Bob")
            })
            .await;
        })
        .await;
}

/// A message to a peer no one hears goes on naming the repeater that
/// carried it until that goes quiet, then waits on its acknowledgment.
#[tokio::test(flavor = "current_thread")]
async fn a_direct_message_waits_on_its_acknowledgment_once_its_repeaters_go_quiet() {
    LocalSet::new()
        .run_until(async {
            let network = SimulatedNetwork::new();
            // Frames slow enough that the acknowledgment is waited on for
            // longer than the repeaters take to go quiet.
            let near = network.add_radio_with_config(255, 400);
            let middle = network.add_radio_with_config(255, 400);
            network.connect_bidirectional(near.id(), middle.id());
            let alice = board(near, [0x11; 32]).await;
            repeater(middle, [0x33; 32]).await;
            let nowhere = *SoftwareIdentity::from_secret_bytes(&[0x44; 32]).public_key();

            let chat = alice
                .node
                .direct_chat(&address(&nowhere), "Nowhere", &alice.node.avatar())
                .unwrap();
            let sent = alice
                .node
                .send(chat.id, "Anyone out there?", None, false)
                .unwrap();
            until("the repeater was not heard carrying it", || {
                matches!(
                    how_sent(&alice, chat.id, sent.id),
                    (Delivery::Sent, Some(_))
                )
            })
            .await;
            until("it never settled into waiting", || {
                how_sent(&alice, chat.id, sent.id).0 == Delivery::Confirming
            })
            .await;
        })
        .await;
}

/// A message that waits on a session with forward secrecy reads as the
/// request for that session goes: sent, naming the repeater that carried
/// the request, then waiting. The message itself never leaves, as no
/// session is had.
#[tokio::test(flavor = "current_thread")]
async fn a_message_waiting_on_its_session_shows_the_request_going() {
    LocalSet::new()
        .run_until(async {
            let network = SimulatedNetwork::new();
            let near = network.add_radio_with_config(255, 400);
            let middle = network.add_radio_with_config(255, 400);
            network.connect_bidirectional(near.id(), middle.id());
            let alice = board(near, [0x11; 32]).await;
            repeater(middle, [0x33; 32]).await;
            let nowhere = *SoftwareIdentity::from_secret_bytes(&[0x44; 32]).public_key();
            phone_inserts(&alice.sim, prop::DEV_PEERS, &nowhere.0);
            alice.node.pump();
            let peer = alice.node.peers()[0].id;
            alice.node.set_forward_secrecy(peer, true);

            let chat = alice
                .node
                .direct_chat(&address(&nowhere), "Nowhere", &alice.node.avatar())
                .unwrap();
            assert!(alice.node.chat(chat.id).unwrap().forward_secret);
            let sent = alice
                .node
                .send(chat.id, "Anyone out there?", None, true)
                .unwrap();
            until("the repeater was not heard carrying the request", || {
                matches!(
                    how_sent(&alice, chat.id, sent.id),
                    (Delivery::Sent, Some(_))
                )
            })
            .await;
            until("it never settled into waiting", || {
                how_sent(&alice, chat.id, sent.id).0 == Delivery::Confirming
            })
            .await;
            assert!(
                matches!(
                    alice.mesh.pfs_status(&nowhere).await.unwrap(),
                    PfsStatus::Requested
                ),
                "the message waits on the session"
            );
        })
        .await;
}

/// A group's message, which no one acknowledges, ends at Sent, naming
/// the repeater that carried it.
#[tokio::test(flavor = "current_thread")]
async fn a_group_message_ends_at_sent_via_its_repeater() {
    LocalSet::new()
        .run_until(async {
            let network = SimulatedNetwork::new();
            let near = network.add_radio_with_config(255, 20);
            let middle = network.add_radio_with_config(255, 20);
            network.connect_bidirectional(near.id(), middle.id());
            let alice = board(near, [0x11; 32]).await;
            repeater(middle, [0x33; 32]).await;
            let key = WellKnownGroups::derive().public;
            alice
                .mesh
                .join(&umsh::node::Group::private(key, ""))
                .await
                .unwrap();

            let mut chats = Chats::new();
            alice.node.chats(&mut chats);
            let public = chats
                .iter()
                .find(|chat| &*chat.name == "Public")
                .expect("the Public group")
                .id;
            let sent = alice.node.send(public, "Radio check", None, false).unwrap();
            until("the repeater was not heard carrying it", || {
                matches!(how_sent(&alice, public, sent.id), (Delivery::Sent, Some(_)))
            })
            .await;
            tokio::time::sleep(Duration::from_millis(3_000)).await;
            assert_eq!(how_sent(&alice, public, sent.id).0, Delivery::Sent);
            // Nothing came of it to announce.
            while let Some(event) = alice.node.next_event() {
                assert!(!matches!(event, NodeEvent::Settled { .. }), "{event:?}");
            }
        })
        .await;
}

/// The Public group's chat on `board`.
fn public_chat(board: &Board) -> u32 {
    let mut chats = Chats::new();
    board.node.chats(&mut chats);
    chats
        .iter()
        .find(|chat| &*chat.name == "Public")
        .expect("the Public group")
        .id
}

/// A group's frame the radio gave up on, the channel busy on every
/// attempt, goes again once the channel clears: the message arrives, and
/// the sender's row ends at Sent.
#[tokio::test(flavor = "current_thread")]
async fn a_group_frame_given_up_on_a_busy_channel_goes_again() {
    LocalSet::new()
        .run_until(async {
            let network = SimulatedNetwork::new();
            let near = network.add_radio_with_config(255, 20);
            let far = network.add_radio_with_config(255, 20);
            network.connect_bidirectional(near.id(), far.id());
            let near_id = near.id();
            let alice = board(near, [0x11; 32]).await;
            let bob = board(far, [0x22; 32]).await;
            let public = public_chat(&alice);
            let bob_public = public_chat(&bob);
            while bob.node.next_event().is_some() {}

            let abandoned = alice.mac.counters().await.tx_abandoned;
            network.hold_channel_busy(near_id, u32::from(umsh_mac::MAX_CAD_ATTEMPTS));
            let sent = alice.node.send(public, "Radio check", None, false).unwrap();
            let mut arrived = false;
            until("the message never arrived", || {
                while let Some(event) = bob.node.next_event() {
                    arrived |= matches!(
                        event,
                        NodeEvent::Arrived { chat, .. } if chat == bob_public
                    );
                }
                arrived
            })
            .await;
            assert!(
                alice.mac.counters().await.tx_abandoned > abandoned,
                "the radio never gave up on a frame"
            );
            until("the message did not end at Sent", || {
                how_sent(&alice, public, sent.id).0 == Delivery::Sent
            })
            .await;
        })
        .await;
}

/// A group's frame the channel never clears for goes again only so many
/// times, and then is not delivered.
#[tokio::test(flavor = "current_thread")]
async fn a_group_frame_on_a_channel_that_never_clears_is_not_delivered() {
    LocalSet::new()
        .run_until(async {
            let network = SimulatedNetwork::new();
            let near = network.add_radio_with_config(255, 20);
            let near_id = near.id();
            let alice = board(near, [0x11; 32]).await;
            let public = public_chat(&alice);

            let abandoned = alice.mac.counters().await.tx_abandoned;
            network.hold_channel_busy(near_id, u32::MAX);
            let sent = alice.node.send(public, "Radio check", None, false).unwrap();
            until("the message was never given up", || {
                how_sent(&alice, public, sent.id).0 == Delivery::Undelivered
            })
            .await;
            let given_up = alice.mac.counters().await.tx_abandoned - abandoned;
            assert!(
                given_up > u32::from(umsh_text::node_adapter::UNAIRED_RETRIES),
                "it went again before it failed: {given_up}"
            );
        })
        .await;
}

/// A ping to a peer beyond a repeater is answered by way of it: the answer
/// names the repeater and says how each hop was heard, and the route to
/// the peer is read once it has come.
#[tokio::test(flavor = "current_thread")]
async fn a_ping_through_a_repeater_names_it_and_reads_each_hop() {
    LocalSet::new()
        .run_until(async {
            let network = SimulatedNetwork::new();
            let near = network.add_radio_with_config(255, 20);
            let middle = network.add_radio_with_config(255, 20);
            let far = network.add_radio_with_config(255, 20);
            network.connect_bidirectional(near.id(), middle.id());
            network.connect_bidirectional(middle.id(), far.id());
            let alice = board(near, [0x11; 32]).await;
            let ridge = repeater(middle, [0x33; 32]).await;
            let bob = board(far, [0x22; 32]).await;

            phone_inserts(&alice.sim, prop::DEV_PEERS, &bob.key.0);
            alice.node.pump();
            let listed = alice.node.peers();
            let peer = listed[0].id;
            alice.node.ping(peer);
            assert_eq!(alice.node.ping_view(peer), Some(PingView::Waiting));
            until("the ping was not answered", || {
                matches!(alice.node.ping_view(peer), Some(PingView::Reply(_)))
            })
            .await;
            let Some(PingView::Reply(reply)) = alice.node.ping_view(peer) else {
                unreachable!();
            };
            let ways = &reply.ways;
            assert_eq!(ways.back_hops, Some(2));
            let stops: Vec<Stop> = ways.rows.iter().map(|row| row.stop).collect();
            assert_eq!(
                stops,
                [
                    Stop::You,
                    Stop::Repeater([ridge.0[0], ridge.0[1]]),
                    Stop::Peer
                ]
            );
            assert_eq!(ways.back_lost, None);
            assert_eq!(ways.hops.len(), 2);
            assert!(
                ways.hops
                    .iter()
                    .all(|hop| hop.way == Way::Back && matches!(hop.leg, Leg::Heard(_))),
                "{:?}",
                ways.hops
            );
            // A peer whose counter no reservation covers yet answers with a
            // bare ack, and reserves one for the next ping. That one's
            // answer reports the way out too, which crossed the same
            // repeater: one row both ways cross.
            alice.node.ping(peer);
            until("the way out was not reported", || {
                matches!(
                    alice.node.ping_view(peer),
                    Some(PingView::Reply(reply)) if reply.ways.out_reported
                )
            })
            .await;
            let Some(PingView::Reply(reply)) = alice.node.ping_view(peer) else {
                unreachable!();
            };
            let ways = &reply.ways;
            assert_eq!(
                ways.rows.as_slice(),
                [
                    PingRow {
                        stop: Stop::You,
                        out: true,
                        back: true
                    },
                    PingRow {
                        stop: Stop::Repeater([ridge.0[0], ridge.0[1]]),
                        out: true,
                        back: true
                    },
                    PingRow {
                        stop: Stop::Peer,
                        out: true,
                        back: true
                    },
                ]
            );
            assert_eq!((ways.out_hops, ways.back_hops), (Some(2), Some(2)));
            assert_eq!(ways.hops.len(), 4);
            assert!(
                ways.hops.iter().all(|hop| matches!(hop.leg, Leg::Heard(_))),
                "{:?}",
                ways.hops
            );
            until("the route was not read", || {
                alice.node.peer_route(peer).is_some()
            })
            .await;
        })
        .await;
}

/// A route held by hand through a repeater nobody hears misses, each
/// message floods instead and is delivered so, and the route is held
/// still. After two, the route the floods taught is offered in its place;
/// turned down, it is not offered again until the route is held anew, and
/// taken, it replaces the held route.
#[tokio::test(flavor = "current_thread")]
async fn a_held_route_that_misses_floods_and_offers_what_the_floods_taught() {
    LocalSet::new()
        .run_until(async {
            let network = SimulatedNetwork::new();
            let near = network.add_radio_with_config(255, 20);
            let middle = network.add_radio_with_config(255, 20);
            let far = network.add_radio_with_config(255, 20);
            network.connect_bidirectional(near.id(), middle.id());
            network.connect_bidirectional(middle.id(), far.id());
            let alice = board(near, [0x11; 32]).await;
            let ridge = repeater(middle, [0x33; 32]).await;
            let bob = board(far, [0x22; 32]).await;

            phone_inserts(&alice.sim, prop::DEV_PEERS, &bob.key.0);
            alice.node.pump();
            let peer = alice.node.peers()[0].id;
            let chat = alice
                .node
                .direct_chat(&address(&bob.key), "Bob", &alice.node.avatar())
                .unwrap();
            // No repeater answers to this hint.
            let nobody = [0xEE, 0xEE];
            let hold = || alice.node.hold_route(peer, &[nobody], 0, 3_600_000);
            hold();
            until("the held route was not read", || {
                alice
                    .node
                    .peer_route(peer)
                    .is_some_and(|route| route.manual.is_some())
            })
            .await;
            // The chat's header says how far the held route goes.
            assert_eq!(
                alice.node.chat(chat.id).unwrap().kind,
                ChatKind::Peer {
                    hops: Some(2),
                    manual: true
                }
            );

            let alice = &alice;
            let flooded = |text: &'static str| async move {
                let sent = alice.node.send(chat.id, text, None, false).unwrap();
                until("the message was not delivered", || {
                    how_sent(alice, chat.id, sent.id).0 == Delivery::Flooded
                })
                .await;
            };
            flooded("By the ridge").await;
            // The route missed and the flood after it was acknowledged, and
            // the device node holds the same route still.
            let status = alice.mesh.peer_route_status(&bob.key).await.unwrap();
            assert_eq!(status.fallback_acks, 1, "{status:?}");
            assert!(status.hold_remaining_ms.is_some(), "{status:?}");
            assert_eq!(
                status.route,
                umsh::mac::CachedRoute::source(&[umsh_core::RepeaterHint(nobody)]),
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert_eq!(
                alice.node.learned_route(peer),
                None,
                "one miss is not enough"
            );

            flooded("Past the pass").await;
            until("the learned route was not offered", || {
                alice.node.learned_route(peer).is_some()
            })
            .await;
            let learned = alice.node.learned_route(peer).unwrap();
            assert_eq!(learned.hops, 2);
            assert!(learned.via.is_some(), "{learned:?}");

            // Turned down, it is not offered again while the route is held.
            alice.node.keep_manual_route(peer);
            assert_eq!(alice.node.learned_route(peer), None);
            // Held anew, it is, once the floods have taught it again: not
            // before the new hold is read back.
            hold();
            assert_eq!(alice.node.learned_route(peer), None);
            flooded("Down the far side").await;
            flooded("Nearly there").await;
            until("the learned route was not offered again", || {
                alice.node.learned_route(peer).is_some()
            })
            .await;

            // Taken, it replaces the held route.
            alice.node.adopt_learned_route(peer);
            assert_eq!(alice.node.learned_route(peer), None);
            until("the learned route was not taken", || {
                alice
                    .node
                    .peer_route(peer)
                    .is_some_and(|route| route.manual.is_none())
            })
            .await;
            let status = alice.mesh.peer_route_status(&bob.key).await.unwrap();
            assert_eq!(status.hold_remaining_ms, None, "{status:?}");
            assert_eq!(
                status.route,
                umsh::mac::CachedRoute::source(&[umsh_core::RepeaterHint([
                    ridge.0[0], ridge.0[1]
                ])]),
            );
            assert_eq!(alice.node.learned_route(peer), None);
            assert!(matches!(
                alice.node.chat(chat.id).unwrap().kind,
                ChatKind::Peer { manual: false, .. }
            ));
        })
        .await;
}

/// What this device hears is read from its own device node, a page as a
/// repeater would give it, with nothing sent: the repeater heard carrying a
/// ping is listed.
#[tokio::test(flavor = "current_thread")]
async fn this_devices_own_list_is_read_here() {
    LocalSet::new()
        .run_until(async {
            let network = SimulatedNetwork::new();
            let near = network.add_radio_with_config(255, 20);
            let middle = network.add_radio_with_config(255, 20);
            let far = network.add_radio_with_config(255, 20);
            let (near_id, middle_id) = (near.id(), middle.id());
            network.connect_bidirectional(near_id, middle_id);
            network.connect_bidirectional(middle.id(), far.id());
            let alice = board(near, [0x11; 32]).await;
            let ridge = repeater(middle, [0x33; 32]).await;
            let bob = board(far, [0x22; 32]).await;

            phone_inserts(&alice.sim, prop::DEV_PEERS, &bob.key.0);
            alice.node.pump();
            let peer = alice.node.peers()[0].id;
            alice.node.ping(peer);
            until("the ping was not answered", || {
                matches!(alice.node.ping_view(peer), Some(PingView::Reply(_)))
            })
            .await;

            // With alice cut off, only her own table can answer.
            network.disconnect(near_id, middle_id);
            network.disconnect(middle_id, near_id);
            let here = alice.node.address();
            alice.node.ask_listing(&here, false, &[], None);
            until("this device's own list was not read", || {
                alice
                    .node
                    .listing(&here)
                    .is_some_and(|listing| listing.asking.is_none() && listing.count > 0)
            })
            .await;
            let listing = alice.node.listing(&here).unwrap();
            assert!(!listing.no_answer, "{listing:?}");
            assert_eq!(listing.total, Some(listing.count), "{listing:?}");
            assert_eq!(
                alice.node.listed(&here, 0).unwrap().hint,
                [ridge.0[0], ridge.0[1]]
            );
        })
        .await;
}

/// A stranger's first message opens a request, which calls for attention
/// once and is heard from by nobody; later ones, and a new request soon
/// after, arrive quietly; accepted, it is a chat like any other.
#[tokio::test(flavor = "current_thread")]
async fn a_strangers_messages_open_a_quiet_request() {
    LocalSet::new()
        .run_until(async {
            let network = SimulatedNetwork::new();
            let near = network.add_radio_with_config(255, 20);
            let far = network.add_radio_with_config(255, 20);
            network.connect_bidirectional(near.id(), far.id());
            let alice = board(near, [0x11; 32]).await;
            let bob = board(far, [0x22; 32]).await;
            while bob.node.next_event().is_some() {}
            let chat = alice
                .node
                .direct_chat(&address(&bob.key), "Bob", &alice.node.avatar())
                .unwrap();

            // Sends `text`, and returns the chat it landed in on Bob's
            // side and whether it arrived as an arrival.
            let say = async |text| {
                let sent = alice.node.send(chat.id, text, None, false).unwrap();
                let (mut landed, mut arrived) = (None, false);
                until("the message was not delivered", || {
                    while let Some(event) = bob.node.next_event() {
                        match event {
                            NodeEvent::Arrived { chat, .. } => {
                                (landed, arrived) = (Some(chat), true);
                            }
                            NodeEvent::MessageChanged { chat, .. } => {
                                landed = landed.or(Some(chat));
                            }
                            _ => {}
                        }
                    }
                    landed.is_some()
                        && alice.node.message(chat.id, sent.id).unwrap().delivery
                            == Delivery::Delivered
                })
                .await;
                (landed.unwrap(), arrived)
            };

            let (request, arrived) = say("Hello from the trail").await;
            assert!(arrived);
            let summary = bob.node.chat(request).unwrap();
            assert!(summary.request);
            // Not heard from: how many hops away is not kept.
            assert_eq!(
                summary.kind,
                ChatKind::Peer {
                    hops: None,
                    manual: false
                }
            );
            assert_eq!(bob.node.request_count(), 1);
            assert_eq!(bob.node.request_at(0), Some(request));
            let listed = |board: &Board| {
                (0..board.node.chat_count())
                    .filter_map(|i| board.node.chat_at(i))
                    .collect::<Vec<_>>()
            };
            assert!(!listed(&bob).contains(&request));
            assert_eq!(bob.node.unread_chats(), 0);

            // A later message in the request is quiet.
            assert_eq!(say("Anyone there?").await, (request, false));

            // Declined, the next opens a new request, quiet too so soon.
            bob.node.decline_chat(request);
            assert!(bob.node.chat(request).is_none());
            let (again, arrived) = say("Hello?").await;
            assert_ne!(again, request);
            assert!(!arrived);
            assert!(bob.node.chat(again).unwrap().request);

            // Accepted, it is listed with the others.
            bob.node.accept_chat(again);
            assert!(!bob.node.chat(again).unwrap().request);
            assert_eq!(bob.node.request_count(), 0);
            assert_eq!(bob.node.chat_at(0), Some(again));
        })
        .await;
}

/// Waits until `board` turns strangers away, or lets them write again, as
/// its device keeps the setting.
async fn refusing(board: &Board, refuse: bool) {
    board.node.set_refuse_strangers(refuse);
    until("the setting never took", || {
        board.node.pump();
        board.node.refuse_strangers() == Some(refuse)
    })
    .await;
    while board.node.next_event().is_some() {}
}

/// Refusing strangers while the device node takes frames from anyone, as
/// it does before the chats name whom they accept or once more were named
/// than it holds, what it acknowledged is kept: a stranger's message opens
/// a request. The chats never drop what the device node acknowledged.
#[tokio::test(flavor = "current_thread")]
async fn an_acknowledged_strangers_message_is_kept() {
    LocalSet::new()
        .run_until(async {
            let network = SimulatedNetwork::new();
            let near = network.add_radio_with_config(255, 20);
            let far = network.add_radio_with_config(255, 20);
            network.connect_bidirectional(near.id(), far.id());
            let alice = board(near, [0x11; 32]).await;
            let bob = board(far, [0x22; 32]).await;
            refusing(&bob, true).await;
            let chat = alice
                .node
                .direct_chat(&address(&bob.key), "Bob", &alice.node.avatar())
                .unwrap();

            // Bob's device node has no admission of its own here: it takes
            // the message and acknowledges it, and the chats keep it.
            let sent = alice.node.send(chat.id, "Hello", None, false).unwrap();
            until("the message was not delivered", || {
                alice.node.message(chat.id, sent.id).unwrap().delivery == Delivery::Delivered
            })
            .await;
            until("no request opened", || bob.node.request_count() == 1).await;
            assert_eq!(bob.node.strangers_refused(), 0);
            assert!(bob.node.find_direct_chat(&address(&alice.key)).is_some());
        })
        .await;
}

/// Whom Bob's chats accept, as they last published it.
static BOB_ACCEPTS: std::sync::Mutex<Option<Vec<[u8; 32]>>> = std::sync::Mutex::new(None);

fn bob_accepts(keys: &[[u8; 32]]) {
    *BOB_ACCEPTS.lock().unwrap() = Some(keys.to_vec());
}

/// Whom Bob's device node admits: anyone his chats accept.
fn bob_admits(key: &[u8; 32]) -> bool {
    BOB_ACCEPTS
        .lock()
        .unwrap()
        .as_ref()
        .is_none_or(|keys| keys.contains(key))
}

/// Bob's device node, declining anyone his chats do not accept.
struct BobRefuses;

impl umsh_mac::SenderAdmission for BobRefuses {
    fn admits(&self, _local: &PublicKey, sender: &PublicKey) -> bool {
        bob_admits(&sender.0)
    }
}

/// Refusing strangers, the device node declines what a stranger asks
/// acknowledgment for. A chat opened with them accepts them before it
/// returns, and what they send next is taken.
#[tokio::test(flavor = "current_thread")]
async fn an_accepted_stranger_is_taken_at_once() {
    LocalSet::new()
        .run_until(async {
            let network = SimulatedNetwork::new();
            let near = network.add_radio_with_config(255, 20);
            let far = network.add_radio_with_config(255, 20);
            network.connect_bidirectional(near.id(), far.id());
            let alice = board(near, [0x11; 32]).await;
            let bob = board(far, [0x22; 32]).await;
            bob.node.publish_accepted(bob_accepts);
            assert!(BOB_ACCEPTS.lock().unwrap().is_some());
            bob.mac.set_sender_admission(Some(&BobRefuses)).await;
            refusing(&bob, true).await;
            let chat = alice
                .node
                .direct_chat(&address(&bob.key), "Bob", &alice.node.avatar())
                .unwrap();

            alice.node.send(chat.id, "Hello", None, false).unwrap();
            let deadline = Instant::now() + PATIENCE;
            while bob.mac.counters().await.rx_sender_declined == 0 {
                assert!(Instant::now() < deadline, "the stranger was never declined");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert_eq!(bob.node.request_count(), 0);
            assert_eq!(bob.node.strangers_refused(), 0);

            open_chat_with(&bob, &alice);
            let accepted = BOB_ACCEPTS.lock().unwrap().clone().unwrap();
            assert!(
                accepted.contains(&alice.key.0),
                "accepted as the chat opened"
            );
            let sent = alice
                .node
                .send(chat.id, "Hello again", None, false)
                .unwrap();
            until("the message was not delivered", || {
                alice.node.message(chat.id, sent.id).unwrap().delivery == Delivery::Delivered
            })
            .await;
            assert_eq!(bob.node.request_count(), 0);
        })
        .await;
}
