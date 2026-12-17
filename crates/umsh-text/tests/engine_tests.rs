//! Deterministic reducer simulations for the text engine: compose, receive,
//! duplication, gaps, repair, fragmentation, resets, and the resend service.

#![cfg(feature = "std")]

use umsh_core::{NodeHint, PublicKey, ShortGroupId};
use umsh_text::codec;
use umsh_text::engine::sequence::MessageHandle;
use umsh_text::engine::{
    ArchiveResult, CompletionStatus, ComposeError, ComposeIntent, ComposeRef, DeliveryState,
    Destination, Diagnostic, Direction, Engine, EngineConfig, Event, MissingOffer, MissingOutcome,
    MissingRefused, MutationKind, Output, PartialMessage, Presence, RegardingRef, RepairOutcome,
    RepairRefused, ResolvedRef, StreamCheckpoint, destination_for,
};
use umsh_text::model::option;
use umsh_text::requests::Standing;
use umsh_text::validate::{DeliveryPath, DirectAndGroupProfile, Envelope, ValidateError};
use umsh_text::{
    ConversationKey, Fragment, MessageSequence, MessageType, SenderScope, TextMessage, WireRef,
};

const LOCAL: PublicKey = PublicKey([0xAA; 32]);
const PEER: PublicKey = PublicKey([0x11; 32]);
const GROUP: ShortGroupId = ShortGroupId([
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10,
]);
const MEMBER_HINT: NodeHint = NodeHint([0x33, 0x44, 0x55]);

type TestEngine = Engine<DirectAndGroupProfile, 4, 24>;

fn engine() -> TestEngine {
    Engine::new(DirectAndGroupProfile, LOCAL, EngineConfig::default(), 42)
}

fn direct_conv() -> ConversationKey {
    ConversationKey::Direct { peer: PEER }
}

fn direct_envelope() -> Envelope {
    Envelope {
        path: DeliveryPath::Unicast,
        conversation: direct_conv(),
        sender: SenderScope::Peer(PEER),
    }
}

fn group_conv() -> ConversationKey {
    ConversationKey::GroupChat { group: GROUP }
}

fn group_envelope() -> Envelope {
    Envelope {
        path: DeliveryPath::Multicast,
        conversation: group_conv(),
        sender: SenderScope::ClaimedMember(MEMBER_HINT),
    }
}

/// Drained output with any arena body resolved to an owned string.
#[derive(Debug, Clone)]
enum Drained {
    Transmit {
        destination: Destination,
        payload: Vec<u8>,
    },
    StoreCheckpoint {
        #[allow(dead_code, reason = "read through `Debug` when an assertion fails")]
        conversation: ConversationKey,
        next_id: u8,
    },
    LookupOutbound {
        request_id: u32,
        conversation: ConversationKey,
        sequence: MessageSequence,
    },
    StoreArchive {
        message_id: u8,
        fragment: Option<u8>,
        payload: Vec<u8>,
    },
    DeleteArchive {
        message_id: u8,
    },
    Insert {
        handle: MessageHandle,
        wire_id: Option<u8>,
        body: String,
        status: CompletionStatus,
        message_type: MessageType,
        regarding: Option<ResolvedRef>,
        client_token: Option<u32>,
        sender_handle: Option<String>,
        bg_color: Option<[u8; 3]>,
        text_color: Option<[u8; 3]>,
        presence: Presence,
        late: bool,
        notify: bool,
        unknown_original: bool,
    },
    UpdateBody {
        handle: MessageHandle,
        body: String,
        status: CompletionStatus,
        #[allow(dead_code, reason = "read through `Debug` when an assertion fails")]
        late: bool,
        notify: bool,
    },
    Edit {
        original: ResolvedRef,
        body: String,
    },
    Delete {
        original: ResolvedRef,
    },
    Placeholder {
        handle: MessageHandle,
        presence: Presence,
    },
    Event(Event),
    Diagnostic(Diagnostic),
}

fn drain(engine: &mut TestEngine) -> Vec<Drained> {
    let mut outputs = Vec::new();
    while let Some(output) = engine.poll_output() {
        outputs.push(match output {
            Output::Transmit(tx) => Drained::Transmit {
                destination: tx.destination,
                payload: tx.payload.to_vec(),
            },
            Output::StoreCheckpoint {
                conversation,
                next_id,
                ..
            } => Drained::StoreCheckpoint {
                conversation,
                next_id,
            },
            Output::LookupOutbound {
                request_id,
                conversation,
                sequence,
            } => Drained::LookupOutbound {
                request_id,
                conversation,
                sequence,
            },
            Output::StoreArchive { key, payload } => Drained::StoreArchive {
                message_id: key.message_id,
                fragment: key.fragment,
                payload: payload.to_vec(),
            },
            Output::DeleteArchive { message_id, .. } => Drained::DeleteArchive { message_id },
            Output::StoreMessage(mutation) => match mutation.kind {
                MutationKind::Insert {
                    wire_id,
                    body,
                    status,
                    message_type,
                    regarding,
                    client_token,
                    sender_handle,
                    bg_color,
                    text_color,
                    presence,
                    late,
                    notify,
                    unknown_original,
                    ..
                } => Drained::Insert {
                    handle: mutation.handle,
                    wire_id,
                    body: engine.body(&body).to_string(),
                    status,
                    message_type,
                    regarding,
                    client_token,
                    sender_handle: sender_handle.map(|text| engine.body(&text).to_string()),
                    bg_color,
                    text_color,
                    presence,
                    late,
                    notify,
                    unknown_original,
                },
                MutationKind::UpdateBody {
                    body,
                    status,
                    late,
                    notify,
                } => Drained::UpdateBody {
                    handle: mutation.handle,
                    body: engine.body(&body).to_string(),
                    status,
                    late,
                    notify,
                },
                MutationKind::Edit { original, body, .. } => Drained::Edit {
                    original,
                    body: engine.body(&body).to_string(),
                },
                MutationKind::Delete { original, .. } => Drained::Delete { original },
                MutationKind::Placeholder { presence } => Drained::Placeholder {
                    handle: mutation.handle,
                    presence,
                },
            },
            Output::Event(event) => Drained::Event(event),
            Output::Diagnostic(diagnostic) => Drained::Diagnostic(diagnostic),
        });
    }
    outputs
}

fn parse_payload(payload: &[u8]) -> umsh_text::OwnedTextMessage {
    umsh_text::OwnedTextMessage::from(codec::parse(payload).expect("transmitted payload parses"))
}

/// Encode a message and feed it to the engine as received traffic.
fn feed(
    engine: &mut TestEngine,
    envelope: &Envelope,
    sender_key: Option<PublicKey>,
    message: &TextMessage<'_>,
    now_ms: u64,
) {
    let mut buffer = [0u8; 512];
    let len = codec::encode(message, &mut buffer).unwrap();
    engine
        .receive(envelope, sender_key, &buffer[..len], now_ms)
        .expect("receive should validate");
}

fn sequenced(id: u8, body: &str) -> TextMessage<'_> {
    let mut message = TextMessage::basic(body);
    message.sequence = Some(MessageSequence::unfragmented(id));
    message
}

fn fragment_msg(id: u8, index: u8, count: u8, body: &[u8]) -> Vec<u8> {
    let mut message = TextMessage::basic("");
    message.sequence = Some(MessageSequence {
        message_id: id,
        fragment: Some(Fragment { index, count }),
    });
    message.body = body;
    let mut buffer = [0u8; 512];
    let len = codec::encode(&message, &mut buffer).unwrap();
    buffer[..len].to_vec()
}

// ---------------------------------------------------------------------
// Compose
// ---------------------------------------------------------------------

#[test]
fn compose_commits_checkpoint_before_transmit_and_announces_reset_once() {
    let mut engine = engine();
    engine
        .compose(
            direct_conv(),
            7,
            ComposeIntent::Text {
                body: "hi",
                status: false,
            },
            0,
        )
        .unwrap();
    let outputs = drain(&mut engine);

    // Checkpoint precedes the transmit.
    assert!(matches!(
        outputs[0],
        Drained::StoreCheckpoint { next_id: 1, .. }
    ));
    assert!(matches!(
        outputs[1],
        Drained::DeleteArchive { message_id: 0 }
    ));
    let Drained::Transmit {
        destination,
        payload,
    } = &outputs[2]
    else {
        panic!("expected transmit, got {:?}", outputs[2]);
    };
    assert_eq!(*destination, Destination::Peer(PEER));
    let message = parse_payload(payload);
    assert_eq!(message.sequence, Some(MessageSequence::unfragmented(0)));
    assert!(message.sequence_reset, "fresh stream announces lazy reset");
    assert_eq!(message.body, b"hi");

    let Drained::Insert {
        client_token,
        wire_id,
        ..
    } = &outputs[3]
    else {
        panic!("expected insert mutation");
    };
    assert_eq!(*client_token, Some(7));
    assert_eq!(*wire_id, Some(0));

    // Second compose: no reset flag, next ID.
    engine
        .compose(
            direct_conv(),
            8,
            ComposeIntent::Text {
                body: "again",
                status: false,
            },
            1,
        )
        .unwrap();
    let outputs = drain(&mut engine);
    let Drained::Transmit { payload, .. } = &outputs[2] else {
        panic!("expected transmit");
    };
    let message = parse_payload(payload);
    assert!(!message.sequence_reset);
    assert_eq!(message.sequence, Some(MessageSequence::unfragmented(1)));
}

#[test]
fn restore_checkpoint_continues_without_reset() {
    let mut engine = engine();
    engine.restore(
        &[umsh_text::engine::StreamCheckpoint {
            conversation: direct_conv(),
            next_id: 5,
            epoch: 3,
        }],
        0,
    );
    engine
        .compose(
            direct_conv(),
            1,
            ComposeIntent::Text {
                body: "x",
                status: false,
            },
            0,
        )
        .unwrap();
    let outputs = drain(&mut engine);
    let Drained::Transmit { payload, .. } = &outputs[2] else {
        panic!("expected transmit");
    };
    let message = parse_payload(payload);
    assert_eq!(message.sequence, Some(MessageSequence::unfragmented(5)));
    assert!(
        !message.sequence_reset,
        "restored continuity needs no reset"
    );
}

#[test]
fn compose_fragments_large_body() {
    let mut engine = engine();
    let body: String = "x".repeat(400);
    engine
        .compose(
            direct_conv(),
            1,
            ComposeIntent::Text {
                body: &body,
                status: false,
            },
            0,
        )
        .unwrap();
    let outputs = drain(&mut engine);
    assert!(matches!(
        outputs[1],
        Drained::DeleteArchive { message_id: 0 }
    ));
    assert!(matches!(outputs[2], Drained::Transmit { .. }));
    assert!(
        !outputs[2..]
            .iter()
            .any(|output| matches!(output, Drained::DeleteArchive { .. })),
        "retire the previous archive exactly once before fragment zero"
    );

    let transmits: Vec<_> = outputs
        .iter()
        .filter_map(|output| match output {
            Drained::Transmit { payload, .. } => Some(parse_payload(payload)),
            _ => None,
        })
        .collect();
    assert_eq!(transmits.len(), 3);
    let mut reassembled = Vec::new();
    for (index, message) in transmits.iter().enumerate() {
        let sequence = message.sequence.unwrap();
        let fragment = sequence.fragment.unwrap();
        assert_eq!(fragment.index as usize, index);
        assert_eq!(fragment.count, 3);
        assert_eq!(sequence.message_id, 0);
        if index > 0 {
            // Continuation fragments carry no message-level metadata.
            assert!(!message.sequence_reset);
            assert!(message.sender_handle.is_none());
        }
        reassembled.extend_from_slice(&message.body);
    }
    assert_eq!(reassembled.len(), 400);

    // One insert mutation for the whole logical message.
    assert_eq!(
        outputs
            .iter()
            .filter(|output| matches!(output, Drained::Insert { .. }))
            .count(),
        1
    );
}

#[test]
fn a_me_prefix_makes_typed_text_status_text() {
    assert!(matches!(
        ComposeIntent::typed("/me waves"),
        ComposeIntent::Text {
            body: "waves",
            status: true
        }
    ));
    for plain in ["/me ", "/me   ", "/me", "/mention", " /me waves", "hello"] {
        assert!(matches!(
            ComposeIntent::typed(plain),
            ComposeIntent::Text { body, status: false } if body == plain
        ));
    }

    let mut engine = engine();
    engine
        .compose(direct_conv(), 7, ComposeIntent::typed("/me waves"), 0)
        .unwrap();
    let outputs = drain(&mut engine);
    let Drained::Transmit { payload, .. } = &outputs[2] else {
        panic!("expected transmit");
    };
    let message = parse_payload(payload);
    assert_eq!(message.message_type, MessageType::Status);
    assert_eq!(message.regarding, None);
    assert_eq!(message.body, b"waves");
}

#[test]
fn compose_too_large_is_rejected() {
    let mut engine = engine();
    let body: String = "x".repeat(1601);
    assert!(
        engine
            .compose(
                direct_conv(),
                1,
                ComposeIntent::Text {
                    body: &body,
                    status: false
                },
                0
            )
            .is_err()
    );
}

#[test]
fn compose_edit_and_delete_reuse_original_reference() {
    let mut engine = engine();
    let original = engine
        .compose(
            direct_conv(),
            1,
            ComposeIntent::Text {
                body: "v1",
                status: false,
            },
            0,
        )
        .unwrap();
    drain(&mut engine);

    engine
        .compose(
            direct_conv(),
            2,
            ComposeIntent::Edit {
                original: ComposeRef::Handle(original),
                body: "v2",
            },
            1,
        )
        .unwrap();
    let outputs = drain(&mut engine);
    let Drained::Transmit { payload, .. } = &outputs[2] else {
        panic!("expected transmit");
    };
    let message = parse_payload(payload);
    assert_eq!(message.editing, Some(0), "edit names the original wire ID");
    assert_eq!(message.sequence, Some(MessageSequence::unfragmented(1)));
    assert!(outputs.iter().any(|output| matches!(
        output,
        Drained::Edit { original: ResolvedRef::Handle(handle), .. } if *handle == original
    )));

    engine
        .compose(
            direct_conv(),
            3,
            ComposeIntent::Delete {
                original: ComposeRef::Handle(original),
            },
            2,
        )
        .unwrap();
    let outputs = drain(&mut engine);
    let Drained::Transmit { payload, .. } = &outputs[2] else {
        panic!("expected transmit");
    };
    let message = parse_payload(payload);
    assert_eq!(message.editing, Some(0));
    assert!(message.body.is_empty());
    assert!(outputs.iter().any(|output| matches!(
        output,
        Drained::Delete { original: ResolvedRef::Handle(handle) } if *handle == original
    )));
}

/// A delete carries no body, but its options must still fit the frame. One
/// that does not is refused before anything is sent or its original's
/// archive is retired.
#[test]
fn a_bodyless_message_is_held_to_the_budget() {
    let mut engine = engine();
    let original = engine
        .compose(
            direct_conv(),
            1,
            ComposeIntent::Text {
                body: "v1",
                status: false,
            },
            0,
        )
        .unwrap();
    drain(&mut engine);

    let delete = ComposeIntent::Delete {
        original: ComposeRef::Handle(original),
    };
    let error = engine
        .compose_within(direct_conv(), 2, delete, 0, 1)
        .unwrap_err();
    assert_eq!(error, ComposeError::TooLarge);
    let outputs = drain(&mut engine);
    assert!(!outputs.iter().any(|output| matches!(
        output,
        Drained::StoreCheckpoint { .. }
            | Drained::Transmit { .. }
            | Drained::DeleteArchive { .. }
            | Drained::Delete { .. }
    )));

    // Within the budget, the same delete goes out.
    engine
        .compose_within(direct_conv(), 3, delete, 4, 2)
        .unwrap();
    let outputs = drain(&mut engine);
    let Some(Drained::Transmit { payload, .. }) = outputs
        .iter()
        .find(|output| matches!(output, Drained::Transmit { .. }))
    else {
        panic!("expected transmit");
    };
    assert!(payload.len() <= 4);
    assert!(
        outputs
            .iter()
            .any(|output| matches!(output, Drained::DeleteArchive { .. }))
    );
}

#[test]
fn wire_references_distinguish_generations_across_rollover() {
    let mut first = engine();
    let conversation = direct_conv();
    first.restore(
        &[StreamCheckpoint {
            conversation,
            next_id: 255,
            epoch: 3,
        }],
        0,
    );
    let mut checkpoint = None;
    for (i, expected_epoch) in [3, 4].into_iter().enumerate() {
        first
            .compose(conversation, 1, ComposeIntent::typed("hi"), i as u64)
            .unwrap();
        let mut retired = false;
        while let Some(output) = first.poll_output() {
            match output {
                Output::StoreCheckpoint { next_id, epoch, .. } => {
                    checkpoint = Some(StreamCheckpoint {
                        conversation,
                        next_id,
                        epoch,
                    });
                }
                Output::DeleteArchive { message_id, .. } => {
                    assert_eq!(message_id, 255u8.wrapping_add(i as u8));
                    retired = true;
                }
                Output::Transmit(tx) => {
                    assert!(retired);
                    assert!(!parse_payload(&tx.payload).sequence_reset);
                }
                Output::StoreMessage(m) => {
                    let MutationKind::Insert { epoch, .. } = m.kind else {
                        panic!()
                    };
                    assert_eq!(epoch, expected_epoch);
                }
                _ => {}
            }
        }
        assert_eq!(checkpoint.unwrap().epoch, 4);
    }
    let mut restored = engine();
    restored.restore(&[checkpoint.unwrap()], 0);
    let delete = |message_id, epoch| ComposeIntent::Delete {
        original: ComposeRef::Wire { message_id, epoch },
    };
    assert_eq!(
        restored.compose(conversation, 2, delete(0, 3), 2),
        Err(ComposeError::UnknownOriginal)
    );
    let reply = |message_id, epoch| ComposeIntent::Reply {
        body: "reply",
        status: false,
        regarding: RegardingRef::Wire {
            message_id,
            direction: Direction::Outbound,
            sender_hint: None,
            epoch: Some(epoch),
        },
    };
    assert_eq!(
        restored.compose(conversation, 2, reply(0, 3), 2),
        Err(ComposeError::UnknownRegarding)
    );
    assert!(restored.adopt(conversation, 0, 3, 2).is_none());
    assert!(restored.adopt(conversation, 255, 3, 2).is_some());
    restored.compose(conversation, 2, reply(255, 3), 2).unwrap();
    restored
        .compose(conversation, 3, delete(255, 3), 3)
        .unwrap();
    restored.compose(conversation, 4, delete(0, 4), 4).unwrap();
}

#[test]
fn edits_advance_the_reference_window_even_when_handles_are_still_cached() {
    let mut engine = engine();
    let original = engine
        .compose(direct_conv(), 1, ComposeIntent::typed("first"), 0)
        .unwrap();
    drain(&mut engine);
    let edit = ComposeIntent::Edit {
        original: ComposeRef::Handle(original),
        body: "updated",
    };
    for now in 1..=128 {
        engine.compose(direct_conv(), 2, edit, now).unwrap();
        drain(&mut engine);
    }
    assert_eq!(
        engine.compose(direct_conv(), 3, edit, 129),
        Err(ComposeError::UnknownOriginal)
    );
}

#[test]
fn a_revision_cancels_a_lookup_of_the_superseded_body() {
    let mut engine = engine();
    let original = engine
        .compose(direct_conv(), 1, ComposeIntent::typed("old"), 0)
        .unwrap();
    let archived = drain(&mut engine)
        .into_iter()
        .find_map(|o| match o {
            Drained::Transmit { payload, .. } => Some(payload),
            _ => None,
        })
        .unwrap();
    feed(
        &mut engine,
        &direct_envelope(),
        None,
        &resend_request(0, false),
        1000,
    );
    let request = drain(&mut engine)
        .into_iter()
        .find_map(|o| match o {
            Drained::LookupOutbound { request_id, .. } => Some(request_id),
            _ => None,
        })
        .unwrap();
    engine
        .compose(
            direct_conv(),
            2,
            ComposeIntent::Delete {
                original: ComposeRef::Handle(original),
            },
            1001,
        )
        .unwrap();
    drain(&mut engine);
    engine.archive_result(request, ArchiveResult::Found { payload: &archived }, 1002);
    assert!(
        !drain(&mut engine)
            .iter()
            .any(|o| matches!(o, Drained::Transmit { .. }))
    );
}

#[test]
fn unrelated_edits_do_not_orphan_a_resendable_revision() {
    let mut engine = engine();
    let first = engine
        .compose(direct_conv(), 1, ComposeIntent::typed("first"), 0)
        .unwrap();
    let edit = |original| ComposeIntent::Edit {
        original: ComposeRef::Handle(original),
        body: "revised",
    };
    engine.compose(direct_conv(), 2, edit(first), 1).unwrap();
    let other = engine
        .compose(direct_conv(), 3, ComposeIntent::typed("other"), 2)
        .unwrap();
    drain(&mut engine);
    for i in 0..8 {
        engine
            .compose(direct_conv(), 4, edit(other), 3 + i)
            .unwrap();
        drain(&mut engine);
    }
    engine
        .compose(
            direct_conv(),
            5,
            ComposeIntent::Delete {
                original: ComposeRef::Handle(first),
            },
            12,
        )
        .unwrap();
    assert!(
        drain(&mut engine)
            .iter()
            .any(|o| matches!(o, Drained::DeleteArchive { message_id: 1 }))
    );
}

#[test]
fn wire_referenced_edit_survives_process_restart() {
    // First process: compose the original and persist its checkpoint plus
    // the message's (wire_id, epoch), as the mobile store does.
    let mut first = engine();
    first
        .compose(
            direct_conv(),
            1,
            ComposeIntent::Text {
                body: "v1",
                status: false,
            },
            0,
        )
        .unwrap();
    let outputs = drain(&mut first);
    let Some(Drained::StoreCheckpoint { next_id, .. }) = outputs
        .iter()
        .find(|output| matches!(output, Drained::StoreCheckpoint { .. }))
    else {
        panic!("expected checkpoint");
    };
    let Some(Drained::Insert {
        wire_id: Some(wire_id),
        ..
    }) = outputs
        .iter()
        .find(|output| matches!(output, Drained::Insert { .. }))
    else {
        panic!("expected insert with wire id");
    };

    // Second process: a fresh engine restored from the checkpoint edits the
    // persisted original by wire reference.
    let mut restarted = engine();
    restarted.restore(
        &[StreamCheckpoint {
            conversation: direct_conv(),
            next_id: *next_id,
            epoch: 0,
        }],
        0,
    );
    restarted
        .compose(
            direct_conv(),
            2,
            ComposeIntent::Edit {
                original: ComposeRef::Wire {
                    message_id: *wire_id,
                    epoch: 0,
                },
                body: "v2",
            },
            1,
        )
        .expect("wire-referenced edit composes after restart");
    let outputs = drain(&mut restarted);
    let Some(Drained::Transmit { payload, .. }) = outputs
        .iter()
        .find(|output| matches!(output, Drained::Transmit { .. }))
    else {
        panic!("expected transmit");
    };
    let message = parse_payload(payload);
    assert_eq!(message.editing, Some(*wire_id), "edit names the original");
    assert_eq!(
        message.sequence,
        Some(MessageSequence::unfragmented(*next_id)),
        "restored stream continues its sequence"
    );
    assert!(
        !message.sequence_reset,
        "continuity restored: no Sequence Reset announced"
    );
    // The local mutation exports the unresolved wire reference for the
    // platform to resolve against its persisted rows.
    assert!(outputs.iter().any(|output| matches!(
        output,
        Drained::Edit {
            original: ResolvedRef::Unresolved(WireRef::SenderScoped {
                sender: SenderScope::Local,
                message_id,
            }),
            ..
        } if *message_id == *wire_id
    )));
}

#[test]
fn wire_referenced_edit_is_rejected_without_continuity() {
    // Without a restored checkpoint the stream will announce a Sequence
    // Reset, which invalidates persisted wire IDs as reference targets.
    let mut engine = engine();
    let error = engine
        .compose(
            direct_conv(),
            1,
            ComposeIntent::Edit {
                original: ComposeRef::Wire {
                    message_id: 0,
                    epoch: 0,
                },
                body: "v2",
            },
            0,
        )
        .unwrap_err();
    assert_eq!(error, ComposeError::UnknownOriginal);

    // A restored stream in a newer epoch likewise rejects an older epoch's
    // wire reference.
    let mut restarted = self::engine();
    restarted.restore(
        &[StreamCheckpoint {
            conversation: direct_conv(),
            next_id: 4,
            epoch: 3,
        }],
        0,
    );
    let error = restarted
        .compose(
            direct_conv(),
            1,
            ComposeIntent::Delete {
                original: ComposeRef::Wire {
                    message_id: 2,
                    epoch: 2,
                },
            },
            0,
        )
        .unwrap_err();
    assert_eq!(error, ComposeError::UnknownOriginal);
}

#[test]
fn compose_reply_uses_conversation_reference_form() {
    let mut engine = engine();
    // Receive a group message from a member, then emote about it.
    feed(&mut engine, &group_envelope(), None, &sequenced(9, "yo"), 0);
    let outputs = drain(&mut engine);
    let Drained::Insert { handle, .. } = outputs
        .iter()
        .find(|output| matches!(output, Drained::Insert { .. }))
        .unwrap()
    else {
        unreachable!()
    };

    engine
        .compose(
            group_conv(),
            1,
            ComposeIntent::Reply {
                body: "+1",
                regarding: RegardingRef::Handle(*handle),
                status: true,
            },
            1,
        )
        .unwrap();
    let outputs = drain(&mut engine);
    let Drained::Transmit {
        destination,
        payload,
    } = &outputs[2]
    else {
        panic!("expected transmit");
    };
    assert_eq!(*destination, Destination::Group(GROUP));
    let message = parse_payload(payload);
    assert_eq!(message.message_type, MessageType::Status);
    assert_eq!(
        message.regarding,
        Some(umsh_text::Regarding::Multicast {
            message_id: 9,
            source_prefix: MEMBER_HINT,
        })
    );
}

#[test]
fn reaction_to_inbound_message_by_wire_ref() {
    // Reacting to a message received before this process started: the store
    // remembers the coordinates, the engine has no stream for it at all.
    let mut engine = engine();
    engine
        .compose(
            group_conv(),
            1,
            ComposeIntent::Reply {
                body: "+1",
                regarding: RegardingRef::Wire {
                    message_id: 9,
                    direction: Direction::Inbound,
                    sender_hint: Some(MEMBER_HINT),
                    epoch: Some(0),
                },
                status: true,
            },
            0,
        )
        .expect("wire-referenced emote composes without a live inbound stream");
    let outputs = drain(&mut engine);

    let Some(Drained::Transmit { payload, .. }) = outputs
        .iter()
        .find(|output| matches!(output, Drained::Transmit { .. }))
    else {
        panic!("expected transmit");
    };
    let message = parse_payload(payload);
    assert_eq!(message.message_type, MessageType::Status);
    assert_eq!(
        message.regarding,
        Some(umsh_text::Regarding::Multicast {
            message_id: 9,
            source_prefix: MEMBER_HINT,
        }),
        "the emote names the member's own stream, not ours"
    );

    let Some(Drained::Insert { regarding, .. }) = outputs
        .iter()
        .find(|output| matches!(output, Drained::Insert { .. }))
    else {
        panic!("expected insert");
    };
    assert_eq!(
        *regarding,
        Some(ResolvedRef::Unresolved(WireRef::SenderScoped {
            sender: SenderScope::ClaimedMember(MEMBER_HINT),
            message_id: 9,
        })),
        "no live handle backs the target; the platform matches it"
    );
}

#[test]
fn reaction_to_inbound_group_message_needs_a_sender_hint() {
    // A bare ID is meaningless in a Group Chat: every member numbers its
    // own stream.
    let mut engine = engine();
    let error = engine
        .compose(
            group_conv(),
            1,
            ComposeIntent::Reply {
                body: "+1",
                regarding: RegardingRef::Wire {
                    message_id: 9,
                    direction: Direction::Inbound,
                    sender_hint: None,
                    epoch: None,
                },
                status: true,
            },
            0,
        )
        .unwrap_err();
    assert_eq!(error, ComposeError::UnknownRegarding);
}

#[test]
fn reaction_after_restart_targets_own_message_by_wire() {
    // Reacting to something we ourselves sent in an earlier process.
    let mut first = engine();
    first
        .compose(
            direct_conv(),
            1,
            ComposeIntent::Text {
                body: "mine",
                status: false,
            },
            0,
        )
        .unwrap();
    let outputs = drain(&mut first);
    let Some(Drained::StoreCheckpoint { next_id, .. }) = outputs
        .iter()
        .find(|output| matches!(output, Drained::StoreCheckpoint { .. }))
    else {
        panic!("expected checkpoint");
    };

    let mut restarted = engine();
    restarted.restore(
        &[StreamCheckpoint {
            conversation: direct_conv(),
            next_id: *next_id,
            epoch: 0,
        }],
        0,
    );
    restarted
        .compose(
            direct_conv(),
            2,
            ComposeIntent::Reply {
                body: "<3",
                regarding: RegardingRef::Wire {
                    message_id: 0,
                    direction: Direction::Outbound,
                    sender_hint: None,
                    epoch: Some(0),
                },
                status: true,
            },
            1,
        )
        .expect("wire-referenced emote composes after restart");
    let outputs = drain(&mut restarted);
    let Some(Drained::Transmit { payload, .. }) = outputs
        .iter()
        .find(|output| matches!(output, Drained::Transmit { .. }))
    else {
        panic!("expected transmit");
    };
    let message = parse_payload(payload);
    assert_eq!(
        message.regarding,
        Some(umsh_text::Regarding::Own { message_id: 0 })
    );
    assert!(outputs.iter().any(|output| matches!(
        output,
        Drained::Insert {
            regarding: Some(ResolvedRef::Unresolved(WireRef::SenderScoped {
                sender: SenderScope::Local,
                message_id: 0,
            })),
            ..
        }
    )));
}

#[test]
fn wire_referenced_reaction_is_rejected_without_continuity() {
    // A stream that will announce a Sequence Reset has no valid older IDs.
    let mut engine = engine();
    let error = engine
        .compose(
            direct_conv(),
            1,
            ComposeIntent::Reply {
                body: "<3",
                regarding: RegardingRef::Wire {
                    message_id: 0,
                    direction: Direction::Outbound,
                    sender_hint: None,
                    epoch: Some(0),
                },
                status: true,
            },
            0,
        )
        .unwrap_err();
    assert_eq!(error, ComposeError::UnknownRegarding);

    // A restored stream in a newer epoch rejects an older epoch's reference.
    let mut restarted = self::engine();
    restarted.restore(
        &[StreamCheckpoint {
            conversation: direct_conv(),
            next_id: 4,
            epoch: 3,
        }],
        0,
    );
    let error = restarted
        .compose(
            direct_conv(),
            1,
            ComposeIntent::Reply {
                body: "<3",
                regarding: RegardingRef::Wire {
                    message_id: 2,
                    direction: Direction::Outbound,
                    sender_hint: None,
                    epoch: Some(2),
                },
                status: true,
            },
            0,
        )
        .unwrap_err();
    assert_eq!(error, ComposeError::UnknownRegarding);
}

#[test]
fn empty_body_emote_composes_and_inserts() {
    // Withdrawing a reaction is an emote with no body. It must never be
    // mistaken for a delete—that meaning belongs to an empty *edit*.
    let mut sender = engine();
    feed(
        &mut sender,
        &direct_envelope(),
        None,
        &sequenced(4, "hi"),
        0,
    );
    let _ = drain(&mut sender);
    sender
        .compose(
            direct_conv(),
            1,
            ComposeIntent::Reply {
                body: "",
                regarding: RegardingRef::Wire {
                    message_id: 4,
                    direction: Direction::Inbound,
                    sender_hint: None,
                    epoch: Some(0),
                },
                status: true,
            },
            1,
        )
        .expect("empty emote composes");
    let outputs = drain(&mut sender);
    assert!(
        outputs.iter().any(|output| matches!(
            output,
            Drained::Insert { body, message_type: MessageType::Status, regarding: Some(_), .. }
                if body.is_empty()
        )),
        "withdrawal is an insert, not a delete: {outputs:?}"
    );

    let Some(Drained::Transmit { payload, .. }) = outputs
        .iter()
        .find(|output| matches!(output, Drained::Transmit { .. }))
    else {
        panic!("expected transmit");
    };
    let message = parse_payload(payload);
    assert!(message.body.is_empty());
    assert_eq!(message.editing, None, "no Editing option: not a delete");

    // The receiving side agrees.
    let mut receiver = engine();
    receiver
        .receive(&direct_envelope(), None, payload, 2)
        .expect("withdrawal validates");
    let outputs = drain(&mut receiver);
    assert!(
        outputs.iter().any(|output| matches!(
            output,
            Drained::Insert { body, message_type: MessageType::Status, regarding: Some(_), .. }
                if body.is_empty()
        )),
        "receiver inserts the withdrawal: {outputs:?}"
    );
    assert!(
        !outputs
            .iter()
            .any(|output| matches!(output, Drained::Delete { .. })),
        "receiver must not read it as a delete"
    );
}

// ---------------------------------------------------------------------
// Receive: dedup, gaps, wrap, reset
// ---------------------------------------------------------------------

#[test]
fn duplicate_message_is_suppressed() {
    let mut engine = engine();
    feed(&mut engine, &direct_envelope(), None, &sequenced(0, "a"), 0);
    assert_eq!(
        drain(&mut engine)
            .iter()
            .filter(|output| matches!(output, Drained::Insert { .. }))
            .count(),
        1
    );
    feed(
        &mut engine,
        &direct_envelope(),
        None,
        &sequenced(0, "a"),
        10,
    );
    let outputs = drain(&mut engine);
    assert!(outputs.iter().any(|output| matches!(
        output,
        Drained::Diagnostic(Diagnostic::DuplicateMessage { message_id: 0 })
    )));
    assert!(
        !outputs
            .iter()
            .any(|output| matches!(output, Drained::Insert { .. }))
    );
}

#[test]
fn message_id_is_reusable_only_after_modulo_wrap() {
    let mut engine = engine();
    let envelope = direct_envelope();
    feed(&mut engine, &envelope, None, &sequenced(0, "first zero"), 0);
    drain(&mut engine);

    feed(
        &mut engine,
        &envelope,
        None,
        &sequenced(0, "duplicate zero"),
        1,
    );
    assert!(
        !drain(&mut engine)
            .iter()
            .any(|output| matches!(output, Drained::Insert { .. }))
    );

    for id in 1u8..=u8::MAX {
        feed(
            &mut engine,
            &envelope,
            None,
            &sequenced(id, "advance"),
            u64::from(id) + 1,
        );
        drain(&mut engine);
    }
    feed(
        &mut engine,
        &envelope,
        None,
        &sequenced(0, "wrapped zero"),
        300,
    );
    assert!(
        drain(&mut engine)
            .iter()
            .any(|output| matches!(output, Drained::Insert { body, .. } if body == "wrapped zero"))
    );
}

#[test]
fn gap_triggers_bounded_repair_after_grace() {
    let mut engine = engine();
    feed(&mut engine, &direct_envelope(), None, &sequenced(0, "a"), 0);
    drain(&mut engine);
    // IDs 1 and 2 lost.
    feed(
        &mut engine,
        &direct_envelope(),
        None,
        &sequenced(3, "d"),
        100,
    );
    drain(&mut engine);

    // Before the grace deadline: nothing.
    engine.tick(500);
    assert!(
        !drain(&mut engine)
            .iter()
            .any(|output| matches!(output, Drained::Transmit { .. }))
    );

    // After grace: one request (per-stream serialization), 1-byte form.
    engine.tick(2200);
    let outputs = drain(&mut engine);
    let requests: Vec<_> = outputs
        .iter()
        .filter_map(|output| match output {
            Drained::Transmit {
                payload,
                destination,
            } => {
                assert_eq!(*destination, Destination::Peer(PEER));
                Some(parse_payload(payload))
            }
            _ => None,
        })
        .collect();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].message_type, MessageType::ResendRequest);
    assert_eq!(requests[0].sequence, Some(MessageSequence::unfragmented(1)));
    assert!(requests[0].body.is_empty());
    assert!(outputs.iter().any(|output| matches!(
        output,
        Drained::Event(Event::RepairStarted { message_id: 1, .. })
    )));

    // The repaired message arrives: RepairFinished, and the next tick moves
    // on to ID 2.
    feed(
        &mut engine,
        &direct_envelope(),
        None,
        &sequenced(1, "b"),
        2300,
    );
    let outputs = drain(&mut engine);
    assert!(outputs.iter().any(|output| matches!(
        output,
        Drained::Event(Event::RepairFinished {
            message_id: 1,
            outcome: RepairOutcome::Repaired,
            ..
        })
    )));
    engine.tick(4400);
    let outputs = drain(&mut engine);
    let request = outputs
        .iter()
        .find_map(|output| match output {
            Drained::Transmit { payload, .. } => Some(parse_payload(payload)),
            _ => None,
        })
        .expect("second gap request");
    assert_eq!(request.sequence, Some(MessageSequence::unfragmented(2)));
}

#[test]
fn gaps_past_the_repair_table_add_no_untracked_placeholders() {
    let mut engine = engine();
    feed(&mut engine, &direct_envelope(), None, &sequenced(0, "a"), 0);
    drain(&mut engine);
    let placeholders = |outputs: &[Drained]| {
        outputs
            .iter()
            .filter(|output| {
                matches!(
                    output,
                    Drained::Insert {
                        presence: Presence::GapPending,
                        ..
                    }
                )
            })
            .count()
    };

    // A gap of eight fills the repair table, each with its placeholder.
    feed(
        &mut engine,
        &direct_envelope(),
        None,
        &sequenced(9, "j"),
        100,
    );
    assert_eq!(placeholders(&drain(&mut engine)), 8);

    // A second gap of eight finds no room to track a repair, so it shows no
    // spinner that nothing would ever resolve.
    feed(
        &mut engine,
        &direct_envelope(),
        None,
        &sequenced(18, "s"),
        200,
    );
    assert_eq!(placeholders(&drain(&mut engine)), 0);
}

#[test]
fn oversized_gap_rebaselines_without_repair() {
    let mut engine = engine();
    feed(&mut engine, &direct_envelope(), None, &sequenced(0, "a"), 0);
    drain(&mut engine);
    // Gap of 40 messages: beyond the automatic bound.
    feed(
        &mut engine,
        &direct_envelope(),
        None,
        &sequenced(41, "z"),
        100,
    );
    drain(&mut engine);
    engine.tick(60_000);
    assert!(
        !drain(&mut engine)
            .iter()
            .any(|output| matches!(output, Drained::Transmit { .. }))
    );
}

#[test]
fn gap_across_wrap_is_repaired() {
    let mut engine = engine();
    feed(
        &mut engine,
        &direct_envelope(),
        None,
        &sequenced(254, "a"),
        0,
    );
    drain(&mut engine);
    feed(
        &mut engine,
        &direct_envelope(),
        None,
        &sequenced(1, "b"),
        100,
    );
    drain(&mut engine);
    engine.tick(2200);
    let request = drain(&mut engine)
        .iter()
        .find_map(|output| match output {
            Drained::Transmit { payload, .. } => Some(parse_payload(payload)),
            _ => None,
        })
        .expect("wrap gap request");
    assert_eq!(request.sequence, Some(MessageSequence::unfragmented(255)));
}

#[test]
fn sequence_reset_starts_new_epoch_without_backfill() {
    let mut engine = engine();
    feed(&mut engine, &direct_envelope(), None, &sequenced(0, "a"), 0);
    drain(&mut engine);
    let mut reset = sequenced(100, "fresh");
    reset.sequence_reset = true;
    feed(&mut engine, &direct_envelope(), None, &reset, 100);
    let outputs = drain(&mut engine);
    assert!(
        outputs
            .iter()
            .any(|output| matches!(output, Drained::Insert { .. }))
    );
    engine.tick(60_000);
    assert!(
        !drain(&mut engine)
            .iter()
            .any(|output| matches!(output, Drained::Transmit { .. }))
    );
}

#[test]
fn unavailable_accounts_for_gap() {
    let mut engine = engine();
    feed(&mut engine, &direct_envelope(), None, &sequenced(0, "a"), 0);
    feed(
        &mut engine,
        &direct_envelope(),
        None,
        &sequenced(2, "c"),
        50,
    );
    drain(&mut engine);

    let mut unavailable = TextMessage::basic("");
    unavailable.message_type = MessageType::MessageUnavailable;
    unavailable.sequence = Some(MessageSequence::unfragmented(1));
    feed(&mut engine, &direct_envelope(), None, &unavailable, 100);
    let outputs = drain(&mut engine);
    assert!(outputs.iter().any(|output| matches!(
        output,
        Drained::Event(Event::MessageUnavailable {
            message_id: 1,
            fragment: None,
            ..
        })
    )));
    engine.tick(60_000);
    assert!(
        !drain(&mut engine)
            .iter()
            .any(|output| matches!(output, Drained::Transmit { .. }))
    );
}

fn extension_typed(id: u8, body: &str) -> TextMessage<'_> {
    let mut message = sequenced(id, body);
    message.message_type = MessageType::Extension(0x20);
    message
}

fn transmits(outputs: &[Drained]) -> usize {
    outputs
        .iter()
        .filter(|output| matches!(output, Drained::Transmit { .. }))
        .count()
}

/// A message of a type this receiver does not recognize is shown as a basic
/// message, in its position.
#[test]
fn unrecognized_message_type_with_a_body_reads_as_a_basic_message() {
    let mut engine = engine();
    feed(&mut engine, &direct_envelope(), None, &sequenced(0, "a"), 0);
    drain(&mut engine);

    feed(
        &mut engine,
        &direct_envelope(),
        None,
        &extension_typed(1, "?"),
        50,
    );
    assert!(drain(&mut engine).iter().any(|output| matches!(
        output,
        Drained::Insert { wire_id: Some(1), body, message_type: MessageType::Basic, .. }
            if body == "?"
    )));
}

/// With no body there is nothing to show, but the message still occupies its
/// sequence position: the next message sees no gap.
#[test]
fn unrecognized_message_type_is_accounted_without_rendering() {
    let mut engine = engine();
    feed(&mut engine, &direct_envelope(), None, &sequenced(0, "a"), 0);
    drain(&mut engine);

    feed(
        &mut engine,
        &direct_envelope(),
        None,
        &extension_typed(1, ""),
        50,
    );
    let outputs = drain(&mut engine);
    assert!(
        !outputs
            .iter()
            .any(|output| matches!(output, Drained::Insert { .. })),
        "nothing renders: {outputs:?}"
    );
    assert!(outputs.iter().any(|output| matches!(
        output,
        Drained::Diagnostic(Diagnostic::NotDisplayed {
            reason: ValidateError::UnrecognizedMessageType(0x20)
        })
    )));

    feed(
        &mut engine,
        &direct_envelope(),
        None,
        &sequenced(2, "c"),
        100,
    );
    let outputs = drain(&mut engine);
    assert!(
        !outputs.iter().any(|output| matches!(
            output,
            Drained::Insert {
                presence: Presence::GapPending,
                ..
            }
        )),
        "no gap is reserved for the accounted position"
    );
    engine.tick(60_000);
    assert_eq!(transmits(&drain(&mut engine)), 0);
}

/// An unrecognized-type message with no body that arrives into a reserved
/// gap ends its repair and removes the placeholder.
#[test]
fn unrecognized_message_type_satisfies_a_reserved_gap() {
    let mut engine = engine();
    feed(&mut engine, &direct_envelope(), None, &sequenced(0, "a"), 0);
    feed(
        &mut engine,
        &direct_envelope(),
        None,
        &sequenced(2, "c"),
        50,
    );
    let placeholder_handle = drain(&mut engine)
        .iter()
        .find_map(|output| match output {
            Drained::Insert {
                handle,
                wire_id: Some(1),
                presence: Presence::GapPending,
                ..
            } => Some(*handle),
            _ => None,
        })
        .expect("gap placeholder");

    feed(
        &mut engine,
        &direct_envelope(),
        None,
        &extension_typed(1, ""),
        100,
    );
    let outputs = drain(&mut engine);
    assert!(outputs.iter().any(|output| matches!(output,
        Drained::Delete { original: ResolvedRef::Handle(h) } if *h == placeholder_handle)));
    engine.tick(60_000);
    assert_eq!(transmits(&drain(&mut engine)), 0);
}

/// A fragmented message of an unrecognized type reassembles like any other,
/// and no fragment is requested.
#[test]
fn unrecognized_message_type_keeps_its_fragments() {
    let mut engine = engine();
    feed(&mut engine, &direct_envelope(), None, &sequenced(0, "a"), 0);
    drain(&mut engine);

    engine
        .receive(&direct_envelope(), None, &fragment_msg(1, 1, 3, b"mid"), 50)
        .unwrap();
    let mut zero = extension_typed(1, "");
    zero.sequence = Some(MessageSequence {
        message_id: 1,
        fragment: Some(Fragment { index: 0, count: 3 }),
    });
    zero.body = b"head";
    feed(&mut engine, &direct_envelope(), None, &zero, 60);
    engine
        .receive(
            &direct_envelope(),
            None,
            &fragment_msg(1, 2, 3, b"tail"),
            70,
        )
        .unwrap();
    let outputs = drain(&mut engine);
    assert!(
        outputs.iter().any(|output| matches!(
            output,
            Drained::UpdateBody { body, status: CompletionStatus::Complete, .. }
                if body == "headmidtail"
        )),
        "the whole message renders: {outputs:?}"
    );
    engine.tick(60_000);
    assert_eq!(transmits(&drain(&mut engine)), 0);
}

/// A presentation option this receiver cannot decode is dropped; the
/// message renders without it.
#[test]
fn undecodable_presentation_option_is_dropped_and_message_kept() {
    let mut engine = engine();
    // Sender Handle that is not UTF-8, then sequence 0, then a 2-byte
    // Text Color.
    let payload = [0x11, 0x80, 0x11, 0x00, 0x52, 0x01, 0x02, 0xFF, b'h', b'i'];
    engine
        .receive(&direct_envelope(), None, &payload, 0)
        .unwrap();
    let outputs = drain(&mut engine);
    assert!(outputs.iter().any(|output| matches!(
        output,
        Drained::Insert { wire_id: Some(0), body, sender_handle: None, text_color: None, .. }
            if body == "hi"
    )));
    assert!(outputs.iter().any(|output| matches!(
        output,
        Drained::Diagnostic(Diagnostic::DroppedPresentationOptions { mask })
            if *mask == (1 << option::SENDER_HANDLE) | (1 << option::TEXT_COLOR)
    )));
}

// ---------------------------------------------------------------------
// Reserved gap slots + in-place fill (ordered repair)
// ---------------------------------------------------------------------

/// A gap reserves an ordered placeholder slot at the live edge; the backfill
/// reuses that same handle in place instead of landing at the bottom.
#[test]
fn gap_reserves_placeholder_then_fills_in_place() {
    let mut engine = engine();
    feed(&mut engine, &direct_envelope(), None, &sequenced(0, "a"), 0);
    drain(&mut engine);
    // ID 1 is lost; ID 2 opens a gap.
    feed(
        &mut engine,
        &direct_envelope(),
        None,
        &sequenced(2, "c"),
        100,
    );
    let outputs = drain(&mut engine);

    let placeholder_pos = outputs
        .iter()
        .position(|output| {
            matches!(output,
                Drained::Insert { wire_id: Some(1), presence: Presence::GapPending, body, .. }
                    if body.is_empty())
        })
        .expect("gap placeholder insert");
    let trigger_pos = outputs
        .iter()
        .position(|output| {
            matches!(
                output,
                Drained::Insert {
                    wire_id: Some(2),
                    presence: Presence::Present,
                    ..
                }
            )
        })
        .expect("triggering message insert");
    assert!(
        placeholder_pos < trigger_pos,
        "the placeholder must sort above the newer message"
    );
    let Drained::Insert {
        handle: placeholder_handle,
        ..
    } = outputs[placeholder_pos]
    else {
        unreachable!()
    };

    // ID 1 finally arrives and fills the reserved slot in place.
    feed(
        &mut engine,
        &direct_envelope(),
        None,
        &sequenced(1, "b"),
        200,
    );
    let outputs = drain(&mut engine);
    let fill = outputs
        .iter()
        .find_map(|output| match output {
            Drained::Insert {
                handle,
                wire_id: Some(1),
                body,
                presence,
                late,
                notify,
                ..
            } => Some((*handle, body.clone(), *presence, *late, *notify)),
            _ => None,
        })
        .expect("backfill insert");
    assert_eq!(
        fill.0, placeholder_handle,
        "fill reuses the reserved handle"
    );
    assert_eq!(fill.1, "b");
    assert_eq!(fill.2, Presence::Present);
    assert!(fill.3, "backfill is flagged received-late");
    assert!(fill.4, "backfill notifies");
}

/// When the missing frame turns out to be an edit, the spinner placeholder is
/// deleted and the edit applies to its referenced original.
#[test]
fn edit_filling_gap_deletes_placeholder() {
    let mut engine = engine();
    feed(
        &mut engine,
        &direct_envelope(),
        None,
        &sequenced(0, "orig"),
        0,
    );
    drain(&mut engine);
    feed(
        &mut engine,
        &direct_envelope(),
        None,
        &sequenced(2, "c"),
        100,
    );
    let outputs = drain(&mut engine);
    let placeholder_handle = outputs
        .iter()
        .find_map(|output| match output {
            Drained::Insert {
                handle,
                wire_id: Some(1),
                presence: Presence::GapPending,
                ..
            } => Some(*handle),
            _ => None,
        })
        .expect("gap placeholder");

    // ID 1 arrives, but it is an edit of ID 0, not a standalone bubble.
    let mut edit = sequenced(1, "edited");
    edit.editing = Some(0);
    feed(&mut engine, &direct_envelope(), None, &edit, 200);
    let outputs = drain(&mut engine);
    assert!(
        outputs.iter().any(|output| matches!(output,
            Drained::Delete { original: ResolvedRef::Handle(h) } if *h == placeholder_handle)),
        "spinner placeholder is removed"
    );
    assert!(
        outputs
            .iter()
            .any(|output| matches!(output, Drained::Edit { body, .. } if body == "edited")),
        "the edit applies to the referenced original"
    );
}

/// A gap whose repair budget is exhausted flips its placeholder to a visible
/// "unavailable" loss marker rather than spinning forever.
#[test]
fn exhausted_gap_flips_placeholder_to_unavailable() {
    let mut engine = engine();
    feed(&mut engine, &direct_envelope(), None, &sequenced(0, "a"), 0);
    drain(&mut engine);
    feed(
        &mut engine,
        &direct_envelope(),
        None,
        &sequenced(2, "c"),
        100,
    );
    let outputs = drain(&mut engine);
    let placeholder_handle = outputs
        .iter()
        .find_map(|output| match output {
            Drained::Insert {
                handle,
                wire_id: Some(1),
                presence: Presence::GapPending,
                ..
            } => Some(*handle),
            _ => None,
        })
        .expect("gap placeholder");

    let mut flipped = None;
    for step in 0..12u64 {
        engine.tick(2_200 + step * 8_200);
        for output in drain(&mut engine) {
            if let Drained::Placeholder {
                handle,
                presence: Presence::Unavailable,
            } = output
            {
                flipped = Some(handle);
            }
        }
    }
    assert_eq!(
        flipped,
        Some(placeholder_handle),
        "exhausted gap becomes an unavailable marker on the same handle"
    );
}

/// The answer to the last request a gap sends fills it like any other: the
/// gap is given up a retry interval after that request, not as it goes out.
#[test]
fn the_answer_to_the_last_request_fills_the_gap() {
    let mut engine = engine();
    feed(&mut engine, &direct_envelope(), None, &sequenced(0, "a"), 0);
    feed(
        &mut engine,
        &direct_envelope(),
        None,
        &sequenced(2, "c"),
        100,
    );
    let placeholder = drain(&mut engine)
        .iter()
        .find_map(|output| match output {
            Drained::Insert {
                handle,
                presence: Presence::GapPending,
                ..
            } => Some(*handle),
            _ => None,
        })
        .expect("gap placeholder");

    let budget = usize::from(EngineConfig::default().max_repair_attempts);
    let mut sent = 0;
    let mut now_ms = 100;
    while sent < budget {
        now_ms += 100;
        engine.tick(now_ms);
        let outputs = drain(&mut engine);
        sent += transmits(&outputs);
        assert_eq!(redrawn(&outputs, placeholder), None, "at {now_ms} ms");
    }

    // The answer, just before the interval is up.
    now_ms += EngineConfig::default().request_retry_ms - 1;
    engine.tick(now_ms);
    assert!(drain(&mut engine).is_empty());
    feed(
        &mut engine,
        &direct_envelope(),
        None,
        &sequenced(1, "b"),
        now_ms,
    );
    let outputs = drain(&mut engine);
    assert!(outputs.iter().any(|output| matches!(
        output,
        Drained::Insert { handle, presence: Presence::Present, body, late: true, .. }
            if *handle == placeholder && body == "b"
    )));
    assert!(outputs.iter().any(|output| matches!(
        output,
        Drained::Event(Event::RepairFinished {
            message_id: 1,
            outcome: RepairOutcome::Repaired,
            ..
        })
    )));
    engine.tick(now_ms + 600_000);
    let outputs = drain(&mut engine);
    assert_eq!(transmits(&outputs), 0);
    assert_eq!(redrawn(&outputs, placeholder), None);
}

/// A stream let go of to make room for another takes its gaps with it:
/// nothing repairs them any more, so none is left waiting.
#[test]
fn an_evicted_stream_leaves_no_gap_waiting() {
    let mut engine = engine();
    feed(&mut engine, &direct_envelope(), None, &sequenced(0, "a"), 0);
    feed(&mut engine, &direct_envelope(), None, &sequenced(9, "j"), 1);
    let slots = waiting(Vec::new(), &drain(&mut engine));
    assert_eq!(slots.len(), 8);

    // As many more senders as there are streams.
    for index in 0..16 {
        let envelope = stranger_envelope(stranger(index));
        feed(
            &mut engine,
            &envelope,
            None,
            &sequenced(0, "hi"),
            10 + u64::from(index),
        );
    }
    assert_eq!(waiting(slots, &drain(&mut engine)), []);
}

/// An answer finds the slot held for it however many messages came since,
/// and a slot whose ID has come around again waits no more.
#[test]
fn an_answer_fills_its_slot_after_many_newer_messages() {
    let mut engine = engine();
    let envelope = stranger_envelope(stranger(1));
    let hear = |engine: &mut TestEngine, id: u8, now_ms| {
        feed_as(
            engine,
            &envelope,
            &encoded(&sequenced(id, "x")),
            Standing::Unaccepted,
            now_ms,
        );
        drain(engine)
    };
    hear(&mut engine, 0, 0);
    let slots = waiting(Vec::new(), &hear(&mut engine, 3, 1));
    let [one, two] = slots[..] else {
        panic!("two slots: {slots:?}");
    };
    for id in 4..40 {
        hear(&mut engine, id, u64::from(id));
    }
    let outputs = hear(&mut engine, 1, 50);
    assert_eq!(redrawn(&outputs, one), Some(Presence::Present));

    for id in 40..=u8::MAX {
        assert_eq!(redrawn(&hear(&mut engine, id, 60), two), None);
    }
    hear(&mut engine, 0, 70);
    hear(&mut engine, 1, 71);
    // Another message 2, not the one the slot was held for.
    let outputs = hear(&mut engine, 2, 72);
    assert_eq!(redrawn(&outputs, two), Some(Presence::Unavailable));
    assert!(outputs.iter().any(|output| matches!(
        output,
        Drained::Insert { handle, late: false, .. } if *handle != two
    )));
}

/// Being told again that a stranger is one takes nothing: not even a
/// reassembly past their share, which the user asked for.
#[test]
fn an_unchanged_standing_takes_nothing() {
    let mut engine = engine();
    let key = stranger(1);
    let envelope = stranger_envelope(key);
    let hear = |engine: &mut TestEngine, id, now_ms| {
        let part = fragment_msg(id, 0, 2, b"ab");
        feed_as(engine, &envelope, &part, Standing::Unaccepted, now_ms);
        drain(engine)
    };
    let handle = shown_handle(&hear(&mut engine, 5, 0));
    let expired = EngineConfig::default().reassembly_ttl_ms + 1;
    tick_through(&mut engine, 0, expired);
    hear(&mut engine, 6, expired);
    let partial = PartialMessage {
        conversation: envelope.conversation,
        sender: envelope.sender,
        sender_key: Some(key),
        count: 2,
        newest_id: Some(6),
        ..member_partial("ab", expired)
    };
    engine
        .request_missing(&partial, Some(handle), expired)
        .expect("it can be asked for");
    assert!(engine.set_standing(|_| Standing::Unaccepted, expired));
    let outputs = tick_through(&mut engine, expired, expired + 4_000);
    assert_eq!(finished(&outputs), []);
    // Both parts, as the one shown is no longer held.
    assert_eq!(asked(&outputs), [0, 1]);
}

/// Every sender's last request running out in one tick, as after the host
/// slept, says more than the output queue holds. What does not fit waits.
#[test]
fn many_gaps_running_out_at_once_are_all_given_up() {
    let mut engine = engine();
    let mut slots = Vec::new();
    let envelopes: Vec<Envelope> = (0..16)
        .map(|index| stranger_envelope(stranger(index)))
        .collect();
    for envelope in &envelopes {
        for id in [0, 2] {
            feed(&mut engine, envelope, None, &sequenced(id, "x"), 10);
            slots = waiting(slots, &drain(&mut engine));
        }
    }
    assert_eq!(slots.len(), 16);
    // Every request has gone, and the last answers are still awaited.
    let mut now_ms = 10;
    let mut requests = 0;
    while requests < 16 * 4 {
        now_ms += 500;
        engine.tick(now_ms);
        let outputs = drain(&mut engine);
        requests += outputs
            .iter()
            .filter(|output| matches!(output, Drained::Transmit { .. }))
            .count();
        slots = waiting(slots, &outputs);
    }
    for envelope in &envelopes[..4] {
        let part = fragment_msg(3, 0, 2, b"ab");
        engine.receive(envelope, None, &part, now_ms).unwrap();
        drain(&mut engine);
    }
    for step in 1..4 {
        engine.tick(now_ms + 120_000 * step);
        slots = waiting(slots, &drain(&mut engine));
    }
    assert_eq!(engine.lost_outputs(), 0);
    assert_eq!(slots, []);
}

/// Every stream losing its standing at once says more than the output queue
/// holds. Nothing is lost, and no slot of an evicted stream is left waiting
/// for a repair that nobody holds.
#[test]
fn every_stream_losing_its_standing_leaves_no_slot_unaccounted_for() {
    let mut engine = engine();
    let mut slots = Vec::new();
    for index in 0..16 {
        let envelope = stranger_envelope(stranger(index));
        for id in [0, 9] {
            feed(&mut engine, &envelope, None, &sequenced(id, "x"), 10);
            slots = waiting(slots, &drain(&mut engine));
        }
    }
    assert_eq!(slots.len(), 16 * 8);
    while !engine.set_standing(|_| Standing::Unaccepted, 20) {
        slots = waiting(slots, &drain(&mut engine));
    }
    slots = waiting(slots, &drain(&mut engine));
    assert_eq!(engine.lost_outputs(), 0);
    assert_eq!(slots.len(), umsh_text::requests::UNACCEPTED_STREAMS * 8);
    for slot in slots {
        assert_eq!(engine.request_repair(slot, 30), Ok(()));
        drain(&mut engine);
    }
}

/// A sender that disclaims the missing frame flips its placeholder to
/// unavailable immediately.
#[test]
fn disclaimed_gap_flips_placeholder_to_unavailable() {
    let mut engine = engine();
    feed(&mut engine, &direct_envelope(), None, &sequenced(0, "a"), 0);
    feed(
        &mut engine,
        &direct_envelope(),
        None,
        &sequenced(2, "c"),
        50,
    );
    let outputs = drain(&mut engine);
    let placeholder_handle = outputs
        .iter()
        .find_map(|output| match output {
            Drained::Insert {
                handle,
                wire_id: Some(1),
                presence: Presence::GapPending,
                ..
            } => Some(*handle),
            _ => None,
        })
        .expect("gap placeholder");

    let mut unavailable = TextMessage::basic("");
    unavailable.message_type = MessageType::MessageUnavailable;
    unavailable.sequence = Some(MessageSequence::unfragmented(1));
    feed(&mut engine, &direct_envelope(), None, &unavailable, 100);
    let outputs = drain(&mut engine);
    assert!(
        outputs.iter().any(|output| matches!(output,
            Drained::Placeholder { handle, presence: Presence::Unavailable }
                if *handle == placeholder_handle)),
        "disclaimed gap becomes an unavailable marker in place"
    );
}

/// Editing a message retires its archived original content and re-issues the
/// archive under the same wire ID with the edited body, so a resend request
/// can only ever serve current content.
#[test]
fn edit_replaces_archive_with_edited_content_only() {
    let mut engine = engine();
    let original = engine
        .compose(
            direct_conv(),
            1,
            ComposeIntent::Text {
                body: "original secret",
                status: false,
            },
            0,
        )
        .unwrap();
    drain(&mut engine);

    engine
        .compose(
            direct_conv(),
            2,
            ComposeIntent::Edit {
                original: ComposeRef::Handle(original),
                body: "edited",
            },
            100,
        )
        .unwrap();
    let outputs = drain(&mut engine);

    let delete_pos = outputs
        .iter()
        .position(|output| matches!(output, Drained::DeleteArchive { message_id: 0 }))
        .expect("original archive retired");
    let (store_pos, replacement) = outputs
        .iter()
        .enumerate()
        .find_map(|(position, output)| match output {
            Drained::StoreArchive {
                message_id: 0,
                fragment: None,
                payload,
            } => Some((position, payload.clone())),
            _ => None,
        })
        .expect("replacement archived under the original ID");
    assert!(
        delete_pos < store_pos,
        "retirement precedes the replacement so stale fragments cannot linger"
    );
    let parsed = parse_payload(&replacement);
    assert_eq!(parsed.sequence, Some(MessageSequence::unfragmented(0)));
    assert_eq!(parsed.body, b"edited");
    assert_eq!(
        parsed.editing, None,
        "the replacement is a plain content frame"
    );

    // The resend service round trip serves the edited content.
    feed(
        &mut engine,
        &direct_envelope(),
        None,
        &resend_request(0, false),
        1_000,
    );
    let outputs = drain(&mut engine);
    let Drained::LookupOutbound { request_id, .. } = outputs
        .iter()
        .find(|output| matches!(output, Drained::LookupOutbound { .. }))
        .unwrap()
    else {
        unreachable!()
    };
    engine.archive_result(
        *request_id,
        ArchiveResult::Found {
            payload: &replacement,
        },
        1_010,
    );
    let resent = drain(&mut engine)
        .iter()
        .find_map(|output| match output {
            Drained::Transmit { payload, .. } => Some(parse_payload(payload)),
            _ => None,
        })
        .expect("resend transmit");
    assert_eq!(resent.body, b"edited");
}

/// Deleting a message retires its archive with no replacement: a later
/// resend request is answered as Message Unavailable, never with content.
#[test]
fn delete_retires_archive_without_replacement() {
    let mut engine = engine();
    let original = engine
        .compose(
            direct_conv(),
            1,
            ComposeIntent::Text {
                body: "retract me",
                status: false,
            },
            0,
        )
        .unwrap();
    drain(&mut engine);

    engine
        .compose(
            direct_conv(),
            2,
            ComposeIntent::Delete {
                original: ComposeRef::Handle(original),
            },
            100,
        )
        .unwrap();
    let outputs = drain(&mut engine);
    assert!(
        outputs
            .iter()
            .any(|output| matches!(output, Drained::DeleteArchive { message_id: 0 }))
    );
    assert!(
        !outputs
            .iter()
            .any(|output| matches!(output, Drained::StoreArchive { message_id: 0, .. })),
        "deleted content is never re-archived"
    );
}

/// A later edit supersedes an earlier edit's own archived frame, so a resend
/// request for the earlier edit's ID cannot return superseded content.
#[test]
fn a_second_edit_retires_the_first_edits_archive() {
    let mut engine = engine();
    let original = engine
        .compose(
            direct_conv(),
            1,
            ComposeIntent::Text {
                body: "first",
                status: false,
            },
            0,
        )
        .unwrap();
    drain(&mut engine);

    engine
        .compose(
            direct_conv(),
            2,
            ComposeIntent::Edit {
                original: ComposeRef::Handle(original),
                body: "second",
            },
            100,
        )
        .unwrap();
    let outputs = drain(&mut engine);
    assert!(
        !outputs[3..]
            .iter()
            .any(|output| matches!(output, Drained::DeleteArchive { message_id: 1 })),
        "the first edit must remain archived after its transmission"
    );

    engine
        .compose(
            direct_conv(),
            3,
            ComposeIntent::Edit {
                original: ComposeRef::Handle(original),
                body: "third",
            },
            200,
        )
        .unwrap();
    let outputs = drain(&mut engine);
    assert!(
        outputs
            .iter()
            .any(|output| matches!(output, Drained::DeleteArchive { message_id: 1 })),
        "the superseded edit's archive is retired"
    );
    assert!(
        outputs
            .iter()
            .any(|output| matches!(output, Drained::DeleteArchive { message_id: 0 })),
        "the original's archive is retired as well"
    );
}

/// Deleting a message retires every earlier edit's archive as well.
#[test]
fn a_delete_retires_earlier_edits_archives() {
    let mut engine = engine();
    let original = engine
        .compose(
            direct_conv(),
            1,
            ComposeIntent::Text {
                body: "first",
                status: false,
            },
            0,
        )
        .unwrap();
    engine
        .compose(
            direct_conv(),
            2,
            ComposeIntent::Edit {
                original: ComposeRef::Handle(original),
                body: "second",
            },
            100,
        )
        .unwrap();
    drain(&mut engine);

    engine
        .compose(
            direct_conv(),
            3,
            ComposeIntent::Delete {
                original: ComposeRef::Handle(original),
            },
            200,
        )
        .unwrap();
    let outputs = drain(&mut engine);
    for id in [0, 1] {
        assert!(
            outputs
                .iter()
                .any(|output| matches!(output, Drained::DeleteArchive { message_id } if *message_id == id)),
            "archive of ID {id} retired"
        );
    }
}

/// An edit arriving for a still-missing original fills the reserved gap slot
/// with the edited content, cancels the repair, and drops the superseded
/// original as a duplicate should it still arrive.
#[test]
fn edit_of_missing_message_fills_placeholder() {
    let mut engine = engine();
    feed(&mut engine, &direct_envelope(), None, &sequenced(0, "a"), 0);
    drain(&mut engine);

    // ID 1 (the original) is lost; ID 2 arrives and is an edit of 1.
    let mut edit = sequenced(2, "edited");
    edit.editing = Some(1);
    feed(&mut engine, &direct_envelope(), None, &edit, 100);
    let outputs = drain(&mut engine);

    let placeholder_handle = outputs
        .iter()
        .find_map(|output| match output {
            Drained::Insert {
                handle,
                wire_id: Some(1),
                presence: Presence::GapPending,
                ..
            } => Some(*handle),
            _ => None,
        })
        .expect("gap placeholder for the missing original");
    assert!(
        outputs.iter().any(|output| matches!(output,
            Drained::Insert {
                handle,
                wire_id: Some(1),
                presence: Presence::Present,
                late: true,
                notify: true,
                body,
                ..
            } if *handle == placeholder_handle && body == "edited")),
        "the edit's content fills the reserved slot in place"
    );
    assert!(outputs.iter().any(|output| matches!(
        output,
        Drained::Event(Event::RepairFinished {
            message_id: 1,
            outcome: RepairOutcome::Repaired,
            ..
        })
    )));

    // No resend request goes out for content the edit superseded.
    engine.tick(60_000);
    assert!(
        !drain(&mut engine)
            .iter()
            .any(|output| matches!(output, Drained::Transmit { .. }))
    );

    // The superseded original still arriving must not overwrite the edit.
    feed(
        &mut engine,
        &direct_envelope(),
        None,
        &sequenced(1, "old"),
        200,
    );
    let outputs = drain(&mut engine);
    assert!(outputs.iter().any(|output| matches!(
        output,
        Drained::Diagnostic(Diagnostic::DuplicateMessage { message_id: 1 })
    )));
    assert!(
        !outputs
            .iter()
            .any(|output| matches!(output, Drained::Insert { body, .. } if body == "old")),
        "stale original content never lands"
    );
}

/// A resend arrives as an edit of a message the receiver never saw, on a
/// stream with no baseline to open a gap from—the first frame ever heard
/// from this sender. The engine cannot resolve the original, so it exports
/// the wire reference for the platform to settle against persisted rows; and
/// the superseded original still arriving later must drop as a duplicate,
/// not render as a second message beside whatever the platform made of the
/// edit.
#[test]
fn edit_of_unknown_original_on_fresh_stream_exports_wire_ref_and_seals_the_id() {
    let mut engine = engine();

    // ID 0 (the original) never arrived; the first frame heard is the edit.
    let mut edit = sequenced(1, "resent");
    edit.editing = Some(0);
    feed(&mut engine, &direct_envelope(), None, &edit, 0);
    let outputs = drain(&mut engine);

    assert!(
        outputs.iter().any(|output| matches!(
            output,
            Drained::Edit {
                original: ResolvedRef::Unresolved(WireRef::SenderScoped {
                    message_id: 0,
                    ..
                }),
                body,
            } if body == "resent"
        )),
        "the unresolvable edit is exported for the platform to settle"
    );
    assert!(
        !outputs
            .iter()
            .any(|output| matches!(output, Drained::Insert { .. })),
        "no gap can open: the edit itself established the baseline"
    );

    // A late copy of the abandoned original—a repeater can still be
    // retrying frames the sender gave up on—duplicates content the edit
    // already delivered.
    feed(
        &mut engine,
        &direct_envelope(),
        None,
        &sequenced(0, "original"),
        100,
    );
    let outputs = drain(&mut engine);
    assert!(outputs.iter().any(|output| matches!(
        output,
        Drained::Diagnostic(Diagnostic::DuplicateMessage { message_id: 0 })
    )));
    assert!(
        !outputs
            .iter()
            .any(|output| matches!(output, Drained::Insert { body, .. } if body == "original")),
        "stale original content never lands"
    );
}

/// A delete arriving for a still-missing original removes the placeholder
/// entirely: the slot's content was retracted, so nothing remains to show.
#[test]
fn delete_of_missing_message_removes_placeholder() {
    let mut engine = engine();
    feed(&mut engine, &direct_envelope(), None, &sequenced(0, "a"), 0);
    drain(&mut engine);

    let mut delete = sequenced(2, "");
    delete.editing = Some(1);
    feed(&mut engine, &direct_envelope(), None, &delete, 100);
    let outputs = drain(&mut engine);

    let placeholder_handle = outputs
        .iter()
        .find_map(|output| match output {
            Drained::Insert {
                handle,
                wire_id: Some(1),
                presence: Presence::GapPending,
                ..
            } => Some(*handle),
            _ => None,
        })
        .expect("gap placeholder");
    assert!(
        outputs.iter().any(|output| matches!(output,
            Drained::Delete { original: ResolvedRef::Handle(handle) }
                if *handle == placeholder_handle)),
        "the placeholder is removed"
    );
    engine.tick(60_000);
    assert!(
        !drain(&mut engine)
            .iter()
            .any(|output| matches!(output, Drained::Transmit { .. }))
    );
}

// ---------------------------------------------------------------------
// Engine-owned notification eligibility
// ---------------------------------------------------------------------

#[test]
fn single_frame_arrival_notifies() {
    let mut engine = engine();
    feed(
        &mut engine,
        &direct_envelope(),
        None,
        &sequenced(0, "hi"),
        0,
    );
    let outputs = drain(&mut engine);
    assert!(
        outputs.iter().any(|output| matches!(
            output,
            Drained::Insert {
                wire_id: Some(0),
                notify: true,
                ..
            }
        )),
        "a single-frame inbound message notifies on arrival"
    );
}

#[test]
fn fragmented_completion_notifies_exactly_once() {
    let mut engine = engine();
    feed_fragment(&mut engine, 5, 0, 2, b"hello ", 0);
    let announce = drain(&mut engine);
    assert!(
        announce.iter().any(|output| matches!(
            output,
            Drained::Insert {
                notify: false,
                status: CompletionStatus::Partial { .. },
                ..
            }
        )),
        "the incomplete announcing insert does not notify"
    );

    feed_fragment(&mut engine, 5, 1, 2, b"world", 100);
    let complete = drain(&mut engine);
    let notifies = complete
        .iter()
        .filter(|output| {
            matches!(
                output,
                Drained::UpdateBody {
                    notify: true,
                    status: CompletionStatus::Complete,
                    ..
                }
            )
        })
        .count();
    assert_eq!(notifies, 1, "completion notifies exactly once");
}

/// Undrained, the progress renders of a long message fill the arena; its
/// final render takes their room instead of coming out empty.
#[test]
fn a_final_render_on_a_full_arena_displaces_progress_renders() {
    let mut engine = engine();
    let fragments: Vec<Vec<u8>> = (0..10u8).map(|index| vec![b'a' + index; 160]).collect();
    for (index, fragment) in fragments.iter().enumerate() {
        feed_fragment(&mut engine, 5, index as u8, 10, fragment, index as u64);
    }

    let outputs = drain(&mut engine);
    let whole: String = fragments
        .iter()
        .map(|fragment| core::str::from_utf8(fragment).unwrap())
        .collect();
    let finals: Vec<_> = outputs
        .iter()
        .filter_map(|output| match output {
            Drained::UpdateBody {
                body,
                status: CompletionStatus::Complete,
                notify,
                ..
            } => Some((body, *notify)),
            _ => None,
        })
        .collect();
    assert_eq!(finals, [(&whole, true)]);
    // The insert announcing the message keeps its body.
    assert!(outputs.iter().any(|output| matches!(
        output,
        Drained::Insert { body, .. } if body.starts_with(&whole[..160])
    )));
    // Every progress render that stayed resolves to its own body.
    for output in &outputs {
        if let Drained::UpdateBody {
            body,
            status: CompletionStatus::Partial { present, .. },
            ..
        } = output
        {
            assert!(body.starts_with(&whole[..160 * present.count_ones() as usize]));
        }
    }
}

#[test]
fn stalled_fragment_notifies_at_deadline_once() {
    let mut engine = engine();
    feed_fragment(&mut engine, 5, 0, 2, b"hello ", 0);
    drain(&mut engine);

    engine.tick(30_000);
    let deadline = drain(&mut engine);
    assert_eq!(
        deadline
            .iter()
            .filter(|output| matches!(output, Drained::UpdateBody { notify: true, .. }))
            .count(),
        1,
        "the notify deadline fires once"
    );

    engine.tick(60_000);
    assert!(
        !drain(&mut engine)
            .iter()
            .any(|output| matches!(output, Drained::UpdateBody { notify: true, .. })),
        "the deadline never notifies twice"
    );
}

#[test]
fn control_frames_do_not_notify() {
    let mut engine = engine();
    feed(
        &mut engine,
        &direct_envelope(),
        None,
        &resend_request(0, false),
        0,
    );
    let outputs = drain(&mut engine);
    assert!(
        !outputs.iter().any(|output| matches!(
            output,
            Drained::Insert { notify: true, .. } | Drained::UpdateBody { notify: true, .. }
        )),
        "control frames never produce a notify"
    );
}

// ---------------------------------------------------------------------
// Resend delivery reconciliation
// ---------------------------------------------------------------------

/// A resend that is acked flips the *original* outbound message's delivery
/// state, rather than tracking a throwaway handle.
#[test]
fn resend_ack_reconciles_original_delivery() {
    let mut engine = engine();
    let original = engine
        .compose(
            direct_conv(),
            1,
            ComposeIntent::Text {
                body: "keep",
                status: false,
            },
            0,
        )
        .unwrap();
    let mut archived = None;
    while let Some(output) = engine.poll_output() {
        if let Output::Transmit(transmission) = &output {
            archived = Some(transmission.payload.to_vec());
        }
    }
    let archived = archived.expect("archived payload");

    feed(
        &mut engine,
        &direct_envelope(),
        None,
        &resend_request(0, false),
        1_000,
    );
    let mut request_id = None;
    while let Some(output) = engine.poll_output() {
        if let Output::LookupOutbound { request_id: id, .. } = output {
            request_id = Some(id);
        }
    }
    let request_id = request_id.expect("lookup request");

    engine.archive_result(
        request_id,
        ArchiveResult::Found { payload: &archived },
        1_010,
    );
    let mut resend_tx = None;
    while let Some(output) = engine.poll_output() {
        if let Output::Transmit(transmission) = output {
            resend_tx = Some(transmission.transmission_id);
        }
    }
    let resend_tx = resend_tx.expect("resend transmit");

    engine.transmit_update(resend_tx, DeliveryState::Acked, 1_020);
    let mut acked = false;
    while let Some(output) = engine.poll_output() {
        if let Output::Event(Event::DeliveryStateChanged {
            handle,
            state: DeliveryState::Acked,
            ..
        }) = output
        {
            assert_eq!(handle, original, "the original message's row is reconciled");
            acked = true;
        }
    }
    assert!(acked, "the resend ack reaches the original handle");
}

// ---------------------------------------------------------------------
// Inbound edits, deletes, replies
// ---------------------------------------------------------------------

#[test]
fn inbound_edit_delete_and_reply_resolve_to_original() {
    let mut engine = engine();
    feed(
        &mut engine,
        &direct_envelope(),
        None,
        &sequenced(0, "v1"),
        0,
    );
    let outputs = drain(&mut engine);
    let Drained::Insert {
        handle: original, ..
    } = outputs
        .iter()
        .find(|output| matches!(output, Drained::Insert { .. }))
        .unwrap()
    else {
        unreachable!()
    };
    let original = *original;

    // Edit.
    let mut edit = sequenced(1, "v2");
    edit.editing = Some(0);
    feed(&mut engine, &direct_envelope(), None, &edit, 10);
    let outputs = drain(&mut engine);
    assert!(outputs.iter().any(|output| matches!(
        output,
        Drained::Edit { original: ResolvedRef::Handle(handle), body }
            if *handle == original && body == "v2"
    )));

    // Reply from the peer to their own message.
    let mut reply = sequenced(2, "re");
    reply.regarding = Some(umsh_text::Regarding::Unicast { message_id: 0 });
    feed(&mut engine, &direct_envelope(), None, &reply, 20);
    let outputs = drain(&mut engine);
    assert!(outputs.iter().any(|output| matches!(
        output,
        Drained::Insert { regarding: Some(ResolvedRef::Handle(handle)), .. }
            if *handle == original
    )));

    // Delete (empty edit).
    let mut delete = sequenced(3, "");
    delete.editing = Some(0);
    feed(&mut engine, &direct_envelope(), None, &delete, 30);
    let outputs = drain(&mut engine);
    assert!(outputs.iter().any(|output| matches!(
        output,
        Drained::Delete { original: ResolvedRef::Handle(handle) } if *handle == original
    )));
}

#[test]
fn inbound_reaction_regarding_edit_id_resolves_to_original() {
    // Senders are supposed to reference the original, but one that references
    // the edit instead still means the same message.
    let mut engine = engine();
    feed(
        &mut engine,
        &direct_envelope(),
        None,
        &sequenced(4, "v1"),
        0,
    );
    let outputs = drain(&mut engine);
    let Some(Drained::Insert { handle, .. }) = outputs
        .iter()
        .find(|output| matches!(output, Drained::Insert { .. }))
    else {
        panic!("expected insert");
    };
    let original = *handle;

    let mut edit = sequenced(5, "v2");
    edit.editing = Some(4);
    feed(&mut engine, &direct_envelope(), None, &edit, 10);
    let _ = drain(&mut engine);

    // The emote names the edit's own ID, not the original's.
    let mut emote = sequenced(6, "+1");
    emote.message_type = MessageType::Status;
    emote.regarding = Some(umsh_text::Regarding::Unicast { message_id: 5 });
    feed(&mut engine, &direct_envelope(), None, &emote, 20);
    let outputs = drain(&mut engine);
    assert!(
        outputs.iter().any(|output| matches!(
            output,
            Drained::Insert { regarding: Some(ResolvedRef::Handle(handle)), .. }
                if *handle == original
        )),
        "reaction lands on the edited message's original slot: {outputs:?}"
    );

    // An edit of the edit collapses too, rather than forming a chain.
    let mut second = sequenced(7, "v3");
    second.editing = Some(5);
    feed(&mut engine, &direct_envelope(), None, &second, 30);
    let _ = drain(&mut engine);
    let mut later = sequenced(8, "<3");
    later.message_type = MessageType::Status;
    later.regarding = Some(umsh_text::Regarding::Unicast { message_id: 7 });
    feed(&mut engine, &direct_envelope(), None, &later, 40);
    let outputs = drain(&mut engine);
    assert!(
        outputs.iter().any(|output| matches!(
            output,
            Drained::Insert { regarding: Some(ResolvedRef::Handle(handle)), .. }
                if *handle == original
        )),
        "edit-of-edit collapses to the first original: {outputs:?}"
    );
}

#[test]
fn peer_reaction_to_our_edit_wire_id_resolves_to_original() {
    // Same tolerance for our own stream: a member reacting to an edit we sent
    // reaches the message it replaced. Group form, so the source prefix keeps
    // the reference off the peer's identically numbered stream.
    let mut engine = engine();
    let original = engine
        .compose(
            group_conv(),
            1,
            ComposeIntent::Text {
                body: "v1",
                status: false,
            },
            0,
        )
        .unwrap();
    let _ = drain(&mut engine);
    engine
        .compose(
            group_conv(),
            2,
            ComposeIntent::Edit {
                original: ComposeRef::Handle(original),
                body: "v2",
            },
            1,
        )
        .unwrap();
    let outputs = drain(&mut engine);
    let Some(Drained::Transmit { payload, .. }) = outputs
        .iter()
        .find(|output| matches!(output, Drained::Transmit { .. }))
    else {
        panic!("expected transmit");
    };
    let edit_id = parse_payload(payload)
        .sequence
        .expect("sequenced")
        .message_id;

    let mut emote = sequenced(0, "+1");
    emote.message_type = MessageType::Status;
    emote.regarding = Some(umsh_text::Regarding::Multicast {
        message_id: edit_id,
        source_prefix: NodeHint([LOCAL.0[0], LOCAL.0[1], LOCAL.0[2]]),
    });
    feed(&mut engine, &group_envelope(), None, &emote, 20);
    let outputs = drain(&mut engine);
    assert!(
        outputs.iter().any(|output| matches!(
            output,
            Drained::Insert { regarding: Some(ResolvedRef::Handle(handle)), .. }
                if *handle == original
        )),
        "reaction to our edit lands on our original: {outputs:?}"
    );
}

/// Our message and the peer's, both numbered 0.
fn colliding_engine() -> (TestEngine, MessageHandle, MessageHandle) {
    let mut engine = engine();
    let mine = engine
        .compose(
            direct_conv(),
            1,
            ComposeIntent::Text {
                body: "mine",
                status: false,
            },
            0,
        )
        .unwrap();
    drain(&mut engine);
    feed(
        &mut engine,
        &direct_envelope(),
        None,
        &sequenced(0, "theirs"),
        10,
    );
    let outputs = drain(&mut engine);
    let theirs = outputs
        .iter()
        .find_map(|output| match output {
            Drained::Insert { handle, .. } => Some(*handle),
            _ => None,
        })
        .unwrap();
    (engine, mine, theirs)
}

#[test]
fn a_one_octet_reference_means_the_recipients_message() {
    let (mut engine, mine, _) = colliding_engine();
    let mut reply = sequenced(1, "which?");
    reply.regarding = Some(umsh_text::Regarding::Unicast { message_id: 0 });
    feed(&mut engine, &direct_envelope(), None, &reply, 20);
    assert!(drain(&mut engine).iter().any(|output| matches!(
        output,
        Drained::Insert { regarding: Some(ResolvedRef::Handle(handle)), .. } if *handle == mine
    )));
}

#[test]
fn a_two_octet_reference_means_the_senders_own_message() {
    let (mut engine, _, theirs) = colliding_engine();
    let mut reply = sequenced(1, "which?");
    reply.regarding = Some(umsh_text::Regarding::Own { message_id: 0 });
    feed(&mut engine, &direct_envelope(), None, &reply, 20);
    assert!(drain(&mut engine).iter().any(|output| matches!(
        output,
        Drained::Insert { regarding: Some(ResolvedRef::Handle(handle)), .. } if *handle == theirs
    )));
}

/// Our ring forgets, so a one-octet reference it does not hold is left for
/// the store, which looks in our messages first.
#[test]
fn a_one_octet_reference_the_ring_has_forgotten_goes_to_our_stream() {
    let mut engine = engine();
    for token in 0..20 {
        engine
            .compose(
                direct_conv(),
                token,
                ComposeIntent::Text {
                    body: "mine",
                    status: false,
                },
                0,
            )
            .unwrap();
    }
    drain(&mut engine);
    feed(
        &mut engine,
        &direct_envelope(),
        None,
        &sequenced(0, "theirs"),
        10,
    );
    drain(&mut engine);

    let mut reply = sequenced(1, "which?");
    reply.regarding = Some(umsh_text::Regarding::Unicast { message_id: 0 });
    feed(&mut engine, &direct_envelope(), None, &reply, 20);
    assert!(drain(&mut engine).iter().any(|output| matches!(
        output,
        Drained::Insert {
            regarding: Some(ResolvedRef::Unresolved(WireRef::SenderScoped {
                sender: SenderScope::Local,
                message_id: 0,
            })),
            ..
        }
    )));
}

/// What a reply or reaction to `target` puts on the air.
fn regarding_sent(engine: &mut TestEngine, target: MessageHandle) -> Option<umsh_text::Regarding> {
    engine
        .compose(
            direct_conv(),
            9,
            ComposeIntent::Reply {
                body: "+1",
                regarding: RegardingRef::Handle(target),
                status: true,
            },
            30,
        )
        .unwrap();
    let outputs = drain(engine);
    outputs.iter().find_map(|output| match output {
        Drained::Transmit { payload, .. } => parse_payload(payload).regarding,
        _ => None,
    })
}

#[test]
fn compose_names_whose_message_it_means() {
    let (mut engine, mine, theirs) = colliding_engine();
    assert_eq!(
        regarding_sent(&mut engine, theirs),
        Some(umsh_text::Regarding::Unicast { message_id: 0 })
    );
    assert_eq!(
        regarding_sent(&mut engine, mine),
        Some(umsh_text::Regarding::Own { message_id: 0 })
    );
}

/// A member's reaction to a message of ours the ring has forgotten is about
/// ours, kept as ours, and not some member's who shares our hint.
#[test]
fn a_group_reference_to_us_outlives_the_ring() {
    let mut engine = engine();
    for token in 0..20 {
        engine
            .compose(
                group_conv(),
                token,
                ComposeIntent::Text {
                    body: "mine",
                    status: false,
                },
                0,
            )
            .unwrap();
    }
    drain(&mut engine);

    let mut emote = sequenced(0, "+1");
    emote.message_type = MessageType::Status;
    emote.regarding = Some(umsh_text::Regarding::Multicast {
        message_id: 0,
        source_prefix: NodeHint([LOCAL.0[0], LOCAL.0[1], LOCAL.0[2]]),
    });
    feed(&mut engine, &group_envelope(), None, &emote, 20);
    assert!(drain(&mut engine).iter().any(|output| matches!(
        output,
        Drained::Insert {
            regarding: Some(ResolvedRef::Unresolved(WireRef::SenderScoped {
                sender: SenderScope::Local,
                message_id: 0,
            })),
            ..
        }
    )));
}

#[test]
fn a_reply_with_an_undecodable_regarding_is_a_reply_to_something_unknown() {
    let mut engine = engine();
    // Sequence 0, then a 3-byte Regarding.
    let payload = [0x21, 0x00, 0x23, 0x05, 0x06, 0x08, 0xFF, b'h', b'i'];
    engine
        .receive(&direct_envelope(), None, &payload, 0)
        .unwrap();
    assert!(drain(&mut engine).iter().any(|output| matches!(
        output,
        Drained::Insert {
            regarding: Some(ResolvedRef::Unknown),
            body,
            message_type: MessageType::Basic,
            ..
        } if body == "hi"
    )));
}

#[test]
fn a_fragmented_reply_with_an_undecodable_regarding_says_so_too() {
    let mut engine = engine();
    // Fragment 0 of 2 of ID 0, then a 3-byte Regarding.
    let first = [0x23, 0x00, 0x00, 0x02, 0x23, 0x05, 0x06, 0x08, 0xFF, b'h'];
    engine.receive(&direct_envelope(), None, &first, 0).unwrap();
    assert!(drain(&mut engine).iter().any(|output| matches!(
        output,
        Drained::Insert {
            regarding: Some(ResolvedRef::Unknown),
            ..
        }
    )));
}

#[test]
fn an_edit_with_an_undecodable_target_stands_as_a_message() {
    let mut engine = engine();
    // Sequence 0, then a 2-byte Editing.
    let payload = [0x21, 0x00, 0x32, 0x05, 0x06, 0xFF, b'h', b'i'];
    engine
        .receive(&direct_envelope(), None, &payload, 0)
        .unwrap();
    assert!(drain(&mut engine).iter().any(|output| matches!(
        output,
        Drained::Insert { unknown_original: true, wire_id: Some(0), body, .. } if body == "hi"
    )));
}

#[test]
fn a_body_that_is_not_utf8_is_shown_as_far_as_it_can_be() {
    let mut engine = engine();
    let payload = [0x21, 0x00, 0xFF, b'h', 0x80, b'i'];
    engine
        .receive(&direct_envelope(), None, &payload, 0)
        .unwrap();
    assert!(drain(&mut engine).iter().any(|output| matches!(
        output,
        Drained::Insert { body, .. } if body == "h\u{FFFD}i"
    )));
}

/// Nothing about a frame's options costs a body that can be read.
#[test]
fn a_message_with_undecodable_sequencing_is_shown_unsequenced() {
    let mut engine = engine();
    // A 2-byte Message Sequence.
    let payload = [0x22, 0x05, 0x06, 0xFF, b'h', b'i'];
    engine
        .receive(&direct_envelope(), None, &payload, 0)
        .unwrap();
    assert!(drain(&mut engine).iter().any(|output| matches!(
        output,
        Drained::Insert { wire_id: None, body, .. } if body == "hi"
    )));
}

// ---------------------------------------------------------------------
// Fragmentation, partial rendering, fragment repair
// ---------------------------------------------------------------------

#[test]
fn fragmented_message_partial_render_then_completion() {
    let mut engine = engine();
    let envelope = direct_envelope();
    engine
        .receive(&envelope, None, &fragment_msg(5, 0, 3, b"one "), 0)
        .unwrap();
    let outputs = drain(&mut engine);
    let Drained::Insert {
        handle,
        body,
        status,
        ..
    } = outputs
        .iter()
        .find(|output| matches!(output, Drained::Insert { .. }))
        .unwrap()
    else {
        unreachable!()
    };
    let handle = *handle;
    assert_eq!(body, "one …");
    assert!(matches!(status, CompletionStatus::Partial { count: 3, .. }));
    assert_eq!(gaps(status), [(4, false)]);

    engine
        .receive(&envelope, None, &fragment_msg(5, 2, 3, b"three"), 10)
        .unwrap();
    let outputs = drain(&mut engine);
    assert!(outputs.iter().any(|output| matches!(
        output,
        Drained::UpdateBody { body, status, .. }
            if body == "one …three" && gaps(status) == [(4, false)]
    )));

    engine
        .receive(&envelope, None, &fragment_msg(5, 1, 3, b"two "), 20)
        .unwrap();
    let outputs = drain(&mut engine);
    assert!(outputs.iter().any(|output| matches!(
        output,
        Drained::UpdateBody { handle: updated, body, status: CompletionStatus::Complete, .. }
            if *updated == handle && body == "one two three"
    )));
}

#[test]
fn late_fragments_cannot_reopen_a_completed_message() {
    let mut engine = engine();
    let envelope = direct_envelope();
    for (index, body) in [(0, b"one ".as_slice()), (1, b"two "), (2, b"three")] {
        let mut message = TextMessage::basic("");
        message.sequence = Some(MessageSequence {
            message_id: 5,
            fragment: Some(Fragment { index, count: 3 }),
        });
        message.sequence_reset = index == 0;
        message.body = body;
        feed(&mut engine, &envelope, None, &message, 10);
        drain(&mut engine);
    }

    let mut duplicate_outputs = Vec::new();
    for (index, body) in [(1, b"two ".as_slice()), (0, b"one "), (2, b"three")] {
        let mut message = TextMessage::basic("");
        message.sequence = Some(MessageSequence {
            message_id: 5,
            fragment: Some(Fragment { index, count: 3 }),
        });
        message.sequence_reset = index == 0;
        message.body = body;
        feed(&mut engine, &envelope, None, &message, 20);
        duplicate_outputs.extend(drain(&mut engine));
    }
    engine.tick(80_000);
    duplicate_outputs.extend(drain(&mut engine));

    assert!(duplicate_outputs.iter().all(|output| !matches!(
        output,
        Drained::Insert { .. } | Drained::UpdateBody { .. } | Drained::Transmit { .. }
    )));
    assert_eq!(
        duplicate_outputs
            .iter()
            .filter(|output| matches!(
                output,
                Drained::Diagnostic(Diagnostic::DuplicateFragment { message_id: 5, .. })
            ))
            .count(),
        3
    );
}

/// Engine with the fragment-repair holdoff pinned to the historical 2 s so
/// the repair-cadence tests keep their timing constants (the default is
/// deliberately larger to cover slow serialized links).
fn repair_test_engine() -> TestEngine {
    let config = EngineConfig {
        fragment_grace_ms: 2_000,
        ..EngineConfig::default()
    };
    Engine::new(DirectAndGroupProfile, LOCAL, config, 42)
}

#[test]
fn stalled_fragment_repair_requests_specific_fragment() {
    let mut engine = repair_test_engine();
    let envelope = direct_envelope();
    engine
        .receive(&envelope, None, &fragment_msg(5, 0, 3, b"a"), 0)
        .unwrap();
    engine
        .receive(&envelope, None, &fragment_msg(5, 2, 3, b"c"), 10)
        .unwrap();
    drain(&mut engine);

    engine.tick(2500); // past reorder grace: schedule + transmit
    engine.tick(4600); // interval passed: transmit the queued request
    let outputs = drain(&mut engine);
    let request = outputs
        .iter()
        .find_map(|output| match output {
            Drained::Transmit { payload, .. } => Some(parse_payload(payload)),
            _ => None,
        })
        .expect("fragment repair request");
    assert_eq!(request.message_type, MessageType::ResendRequest);
    assert_eq!(
        request.sequence,
        Some(MessageSequence {
            message_id: 5,
            fragment: Some(Fragment { index: 1, count: 3 }),
        })
    );
}

#[test]
fn fragmented_repair_serializes_four_attempts_before_advancing() {
    let mut engine = repair_test_engine();
    let envelope = direct_envelope();
    engine
        .receive(&envelope, None, &fragment_msg(5, 0, 4, b"a"), 0)
        .unwrap();
    engine
        .receive(&envelope, None, &fragment_msg(5, 3, 4, b"d"), 10)
        .unwrap();
    drain(&mut engine);

    for now_ms in [2_500, 10_500, 18_500, 26_500] {
        engine.tick(now_ms);
        let outputs = drain(&mut engine);
        let requests: Vec<_> = outputs
            .iter()
            .filter_map(|output| match output {
                Drained::Transmit { payload, .. } => Some(parse_payload(payload)),
                _ => None,
            })
            .collect();
        assert_eq!(requests.len(), 1, "one repair may be outstanding");
        assert_eq!(
            requests[0].sequence,
            Some(MessageSequence {
                message_id: 5,
                fragment: Some(Fragment { index: 1, count: 4 }),
            })
        );
        if now_ms == 26_500 {
            assert!(outputs.iter().any(|output| matches!(
                output,
                Drained::Event(Event::RepairFinished {
                    message_id: 5,
                    outcome: RepairOutcome::Exhausted,
                    ..
                })
            )));
        }
    }

    // After fragment 1 consumes its lifetime budget, the cursor advances to
    // fragment 2. Fragment 1 must not be recreated with a reset attempt count.
    engine.tick(26_501);
    assert!(drain(&mut engine).is_empty());
    engine.tick(28_500);
    let outputs = drain(&mut engine);
    let request = outputs
        .iter()
        .find_map(|output| match output {
            Drained::Transmit { payload, .. } => Some(parse_payload(payload)),
            _ => None,
        })
        .expect("repair should advance to the next missing fragment");
    assert_eq!(
        request.sequence,
        Some(MessageSequence {
            message_id: 5,
            fragment: Some(Fragment { index: 2, count: 4 }),
        })
    );
}

#[test]
fn expired_reassembly_finalizes_with_its_gap() {
    let mut engine = engine();
    let envelope = direct_envelope();
    engine
        .receive(&envelope, None, &fragment_msg(5, 0, 2, b"kept "), 0)
        .unwrap();
    drain(&mut engine);
    engine.tick(200_000);
    let outputs = drain(&mut engine);
    assert!(outputs.iter().any(|output| matches!(
        output,
        Drained::UpdateBody {
            body,
            status: status @ CompletionStatus::Partial { finalized: true, .. },
            ..
        } if body == "kept …" && gaps(status) == [(5, false)]
    )));
    assert!(outputs.iter().any(|output| matches!(
        output,
        Drained::Event(Event::RepairFinished {
            outcome: RepairOutcome::Expired,
            ..
        })
    )));
}

#[test]
fn fragment_unavailable_marks_portion_and_settles() {
    let mut engine = engine();
    let envelope = direct_envelope();
    engine
        .receive(&envelope, None, &fragment_msg(5, 0, 2, b"kept "), 0)
        .unwrap();
    drain(&mut engine);

    let mut unavailable = TextMessage::basic("");
    unavailable.message_type = MessageType::MessageUnavailable;
    unavailable.sequence = Some(MessageSequence {
        message_id: 5,
        fragment: Some(Fragment { index: 1, count: 2 }),
    });
    feed(&mut engine, &envelope, None, &unavailable, 100);
    let outputs = drain(&mut engine);
    assert!(outputs.iter().any(|output| matches!(
        output,
        Drained::UpdateBody {
            body,
            status: status @ CompletionStatus::Partial { finalized: true, .. },
            ..
        } if body == "kept …" && gaps(status) == [(5, true)]
    )));
}

/// The wire checks an index against the count on the same report, not the
/// assembly's: past it, the report names nothing here, and whatever its bit
/// would have been must not keep the slot from settling.
#[test]
fn fragment_unavailable_past_the_assembly_is_ignored() {
    let mut engine = engine();
    let envelope = direct_envelope();
    engine
        .receive(&envelope, None, &fragment_msg(5, 0, 2, b"kept "), 0)
        .unwrap();
    drain(&mut engine);

    // By hand: the encoder refuses the counts a sender may not use.
    let report = |index: u8, count: u8| {
        let mut buffer = [0u8; 16];
        let mut encoder = umsh_core::options::OptionEncoder::new(&mut buffer);
        encoder
            .put(
                option::MESSAGE_TYPE,
                &[MessageType::MessageUnavailable.to_byte()],
            )
            .unwrap();
        encoder
            .put(option::MESSAGE_SEQUENCE, &[5, index, count])
            .unwrap();
        let len = encoder.finish();
        buffer[..len].to_vec()
    };
    // Below the width of the assembly's masks, and past it.
    for (index, count) in [(5, 6), (200, 201)] {
        engine
            .receive(&envelope, None, &report(index, count), 50)
            .unwrap();
        assert!(drain(&mut engine).is_empty());
    }

    engine.receive(&envelope, None, &report(1, 2), 100).unwrap();
    assert!(drain(&mut engine).iter().any(|output| matches!(
        output,
        Drained::UpdateBody {
            body,
            status: status @ CompletionStatus::Partial { finalized: true, .. },
            ..
        } if body == "kept …" && gaps(status) == [(5, true)]
    )));
}

// ---------------------------------------------------------------------
// Group repair: jitter, addressability, cancellation
// ---------------------------------------------------------------------

#[test]
fn group_repair_needs_full_key_and_uses_flagged_group_unicast() {
    let mut engine = engine();
    let member_key = PublicKey([0x33; 32]);

    // Without the full key: unaddressable, no request ever.
    speak(&mut engine, 0);
    feed(&mut engine, &group_envelope(), None, &sequenced(0, "a"), 0);
    feed(&mut engine, &group_envelope(), None, &sequenced(2, "c"), 50);
    drain(&mut engine);
    engine.tick(30_000);
    let outputs = drain(&mut engine);
    assert!(
        !outputs
            .iter()
            .any(|output| matches!(output, Drained::Transmit { .. }))
    );
    assert!(outputs.iter().any(|output| matches!(
        output,
        Drained::Event(Event::RepairFinished {
            outcome: RepairOutcome::Unaddressable,
            ..
        })
    )));

    // With the full key: group-unicast request carrying the group flag.
    let mut engine = engine2();
    speak(&mut engine, 0);
    feed(
        &mut engine,
        &group_envelope(),
        Some(member_key),
        &sequenced(0, "a"),
        0,
    );
    feed(
        &mut engine,
        &group_envelope(),
        Some(member_key),
        &sequenced(2, "c"),
        50,
    );
    drain(&mut engine);
    engine.tick(50 + 2_000 + 50 + 4_000 + 1); // grace + quiet time + max jitter
    let outputs = drain(&mut engine);
    let (destination, request) = outputs
        .iter()
        .find_map(|output| match output {
            Drained::Transmit {
                destination,
                payload,
            } => Some((*destination, parse_payload(payload))),
            _ => None,
        })
        .expect("group repair request");
    assert_eq!(
        destination,
        Destination::GroupPeer {
            group: GROUP,
            peer: member_key
        }
    );
    assert!(request.group_resend);
    assert_eq!(request.sequence, Some(MessageSequence::unfragmented(1)));
}

// ---------------------------------------------------------------------
// Group repair: who asks on their own, and asking for the user
// ---------------------------------------------------------------------

const MEMBER_KEY: PublicKey = PublicKey([0x33; 32]);

/// The member's messages `0` and `2` arrive at `now_ms`; `1` is missing.
/// Returns the placeholder reserved for it, and the presence it got.
fn member_gap(engine: &mut TestEngine, now_ms: u64) -> (MessageHandle, Presence) {
    feed(
        engine,
        &group_envelope(),
        Some(MEMBER_KEY),
        &sequenced(0, "a"),
        now_ms,
    );
    feed(
        engine,
        &group_envelope(),
        Some(MEMBER_KEY),
        &sequenced(2, "c"),
        now_ms,
    );
    drain(engine)
        .iter()
        .find_map(|output| match output {
            Drained::Insert {
                handle,
                wire_id: Some(1),
                presence,
                ..
            } => Some((*handle, *presence)),
            _ => None,
        })
        .expect("a placeholder for the missing message")
}

fn requests(outputs: &[Drained]) -> usize {
    outputs
        .iter()
        .filter(|output| matches!(output, Drained::Transmit { .. }))
        .count()
}

/// The presence a placeholder was last redrawn or filled with, if it was.
fn redrawn(outputs: &[Drained], placeholder: MessageHandle) -> Option<Presence> {
    outputs.iter().rev().find_map(|output| match output {
        Drained::Insert {
            handle, presence, ..
        }
        | Drained::Placeholder { handle, presence }
            if *handle == placeholder =>
        {
            Some(*presence)
        }
        _ => None,
    })
}

/// The slots still waiting for a missing message after `outputs`, given
/// those that were before.
fn waiting(mut slots: Vec<MessageHandle>, outputs: &[Drained]) -> Vec<MessageHandle> {
    for output in outputs {
        let (Drained::Insert {
            handle, presence, ..
        }
        | Drained::Placeholder { handle, presence }) = output
        else {
            continue;
        };
        slots.retain(|held| held != handle);
        if matches!(presence, Presence::GapPending | Presence::GapIdle) {
            slots.push(*handle);
        }
    }
    slots
}

#[test]
fn a_member_that_spoke_lately_repairs_after_its_quiet_time_and_twice_at_most() {
    let mut engine = engine();
    speak(&mut engine, 0);
    let (placeholder, presence) = member_gap(&mut engine, 10_000);
    assert_eq!(presence, Presence::GapPending);

    // Grace plus the 10 s since it spoke: not yet.
    engine.tick(10_000 + 2_000 + 10_000 - 1);
    assert_eq!(requests(&drain(&mut engine)), 0);
    // Within the jitter after that: the first request.
    engine.tick(10_000 + 2_000 + 10_000 + 4_000);
    assert_eq!(requests(&drain(&mut engine)), 1);
    // One retry, a jittered retry interval later.
    engine.tick(40_000);
    assert_eq!(requests(&drain(&mut engine)), 1);
    // Then no more: the gap waits for the user, not lost.
    engine.tick(60_000);
    let outputs = drain(&mut engine);
    assert_eq!(requests(&outputs), 0);
    assert_eq!(redrawn(&outputs, placeholder), Some(Presence::GapIdle));
    assert!(outputs.iter().any(|output| matches!(
        output,
        Drained::Event(Event::RepairFinished {
            outcome: RepairOutcome::Exhausted,
            ..
        })
    )));
    engine.tick(600_000);
    assert_eq!(requests(&drain(&mut engine)), 0);
}

#[test]
fn a_quiet_member_holds_group_gaps_for_the_user() {
    // Never spoke here.
    let mut engine = engine();
    let (placeholder, presence) = member_gap(&mut engine, 0);
    assert_eq!(presence, Presence::GapIdle);
    engine.tick(600_000);
    assert_eq!(requests(&drain(&mut engine)), 0);

    // Asked for: one flagged request, on the next tick.
    assert_eq!(engine.request_repair(placeholder, 600_000), Ok(()));
    assert_eq!(
        redrawn(&drain(&mut engine), placeholder),
        Some(Presence::GapPending)
    );
    engine.tick(600_000);
    let outputs = drain(&mut engine);
    let request = outputs
        .iter()
        .find_map(|output| match output {
            Drained::Transmit { payload, .. } => Some(parse_payload(payload)),
            _ => None,
        })
        .expect("the request the user asked for");
    assert!(request.group_resend);
    assert_eq!(request.sequence, Some(MessageSequence::unfragmented(1)));

    // Unanswered, it goes back to waiting rather than trying again.
    engine.tick(620_000);
    let outputs = drain(&mut engine);
    assert_eq!(requests(&outputs), 0);
    assert_eq!(redrawn(&outputs, placeholder), Some(Presence::GapIdle));
    engine.tick(700_000);
    assert_eq!(requests(&drain(&mut engine)), 0);
}

#[test]
fn a_member_that_spoke_over_a_minute_ago_holds_gaps_for_the_user() {
    let mut engine = engine();
    speak(&mut engine, 0);
    let (_, presence) = member_gap(&mut engine, 60_001);
    assert_eq!(presence, Presence::GapIdle);
    engine.tick(600_000);
    assert_eq!(requests(&drain(&mut engine)), 0);
}

#[test]
fn a_run_of_gaps_asked_for_at_once_goes_one_request_at_a_time() {
    let mut engine = engine();
    feed(
        &mut engine,
        &group_envelope(),
        Some(MEMBER_KEY),
        &sequenced(0, "a"),
        0,
    );
    feed(
        &mut engine,
        &group_envelope(),
        Some(MEMBER_KEY),
        &sequenced(4, "e"),
        0,
    );
    let placeholders: Vec<MessageHandle> = drain(&mut engine)
        .iter()
        .filter_map(|output| match output {
            Drained::Insert {
                handle,
                presence: Presence::GapIdle,
                ..
            } => Some(*handle),
            _ => None,
        })
        .collect();
    assert_eq!(placeholders.len(), 3);
    for placeholder in &placeholders {
        assert_eq!(engine.request_repair(*placeholder, 10_000), Ok(()));
    }
    drain(&mut engine);
    engine.tick(10_000);
    assert_eq!(requests(&drain(&mut engine)), 1);
    engine.tick(11_000);
    assert_eq!(requests(&drain(&mut engine)), 0);
    engine.tick(12_000);
    assert_eq!(requests(&drain(&mut engine)), 1);
    engine.tick(14_000);
    assert_eq!(requests(&drain(&mut engine)), 1);
}

#[test]
fn a_gap_filled_before_it_is_asked_for_is_no_longer_pending() {
    let mut engine = engine();
    let (placeholder, _) = member_gap(&mut engine, 0);
    feed(
        &mut engine,
        &group_envelope(),
        Some(MEMBER_KEY),
        &sequenced(1, "b"),
        100,
    );
    drain(&mut engine);
    assert_eq!(
        engine.request_repair(placeholder, 200),
        Err(RepairRefused::NotPending)
    );
}

#[test]
fn a_group_resend_request_for_an_id_never_sent_goes_unanswered() {
    let mut engine = engine();
    let unicast = Envelope {
        path: DeliveryPath::GroupUnicast,
        conversation: ConversationKey::GroupDirect {
            group: GROUP,
            peer: PEER,
        },
        sender: SenderScope::Peer(PEER),
    };
    feed(&mut engine, &unicast, None, &resend_request(0, true), 1_000);
    let outputs = drain(&mut engine);
    assert!(outputs.iter().any(|output| matches!(
        output,
        Drained::Diagnostic(Diagnostic::UnsentResend { message_id: 0 })
    )));
    assert!(!outputs.iter().any(|output| matches!(
        output,
        Drained::LookupOutbound { .. } | Drained::Transmit { .. }
    )));
}

/// Send one message in the group at `now_ms`, which makes this node a
/// member that repairs the group's gaps on its own for a while.
fn speak(engine: &mut TestEngine, now_ms: u64) {
    engine
        .compose(
            group_conv(),
            900,
            ComposeIntent::Text {
                body: "hi",
                status: false,
            },
            now_ms,
        )
        .unwrap();
    drain(engine);
}

fn engine2() -> TestEngine {
    Engine::new(DirectAndGroupProfile, LOCAL, EngineConfig::default(), 43)
}

#[test]
fn multicast_arrival_cancels_jittered_group_request() {
    let mut engine = engine();
    let member_key = PublicKey([0x33; 32]);
    speak(&mut engine, 0);
    feed(
        &mut engine,
        &group_envelope(),
        Some(member_key),
        &sequenced(0, "a"),
        0,
    );
    feed(
        &mut engine,
        &group_envelope(),
        Some(member_key),
        &sequenced(2, "c"),
        50,
    );
    drain(&mut engine);
    // The repaired message is re-multicast before our jittered deadline.
    feed(
        &mut engine,
        &group_envelope(),
        Some(member_key),
        &sequenced(1, "b"),
        100,
    );
    drain(&mut engine);
    engine.tick(30_000);
    assert!(
        !drain(&mut engine)
            .iter()
            .any(|output| matches!(output, Drained::Transmit { .. }))
    );
}

#[test]
fn hint_collision_suppresses_repair() {
    let mut engine = engine();
    let key_a = PublicKey([0x33; 32]);
    let key_b = PublicKey([0x77; 32]);
    feed(
        &mut engine,
        &group_envelope(),
        Some(key_a),
        &sequenced(0, "a"),
        0,
    );
    drain(&mut engine);
    // Same hint resolves to a different key: collision.
    feed(
        &mut engine,
        &group_envelope(),
        Some(key_b),
        &sequenced(5, "z"),
        50,
    );
    let outputs = drain(&mut engine);
    assert!(outputs.iter().any(|output| matches!(
        output,
        Drained::Diagnostic(Diagnostic::HintCollision { .. })
    )));
    engine.tick(60_000);
    assert!(
        !drain(&mut engine)
            .iter()
            .any(|output| matches!(output, Drained::Transmit { .. }))
    );
}

// ---------------------------------------------------------------------
// Resend service
// ---------------------------------------------------------------------

fn resend_request(id: u8, group_resend: bool) -> TextMessage<'static> {
    let mut message = TextMessage::basic("");
    message.message_type = MessageType::ResendRequest;
    message.sequence = Some(MessageSequence::unfragmented(id));
    message.group_resend = group_resend;
    message
}

/// A 1-byte request for a message that was fragmented is answered with
/// fragment zero (UEP-0020 §resend-request).
#[test]
fn a_one_byte_request_for_a_fragmented_message_gets_fragment_zero() {
    let mut engine = engine();
    let body = "x".repeat(300);
    engine
        .compose(
            direct_conv(),
            1,
            ComposeIntent::Text {
                body: &body,
                status: false,
            },
            0,
        )
        .unwrap();
    let outputs = drain(&mut engine);
    let first = outputs
        .iter()
        .find_map(|output| match output {
            Drained::Transmit { payload, .. } => Some(payload.clone()),
            _ => None,
        })
        .expect("a fragment was sent");

    feed(
        &mut engine,
        &direct_envelope(),
        None,
        &resend_request(0, false),
        1_000,
    );
    let outputs = drain(&mut engine);
    let Some(Drained::LookupOutbound { request_id, .. }) = outputs
        .iter()
        .find(|output| matches!(output, Drained::LookupOutbound { .. }))
    else {
        panic!("expected a lookup");
    };
    // Nothing is stored under the unfragmented key.
    engine.archive_result(*request_id, ArchiveResult::Unknown, 1_010);
    let outputs = drain(&mut engine);
    let Some(Drained::LookupOutbound {
        request_id,
        sequence,
        ..
    }) = outputs
        .iter()
        .find(|output| matches!(output, Drained::LookupOutbound { .. }))
    else {
        panic!("expected a second lookup, for fragment zero");
    };
    assert_eq!(sequence.message_id, 0);
    assert_eq!(sequence.fragment.map(|fragment| fragment.index), Some(0));
    assert!(
        !outputs
            .iter()
            .any(|output| matches!(output, Drained::Transmit { .. })),
        "no Message Unavailable while fragment zero may still be found"
    );

    engine.archive_result(*request_id, ArchiveResult::Found { payload: &first }, 1_020);
    let outputs = drain(&mut engine);
    let Some(Drained::Transmit { payload, .. }) = outputs
        .iter()
        .find(|output| matches!(output, Drained::Transmit { .. }))
    else {
        panic!("expected fragment zero to be sent");
    };
    assert_eq!(*payload, first);

    // With nothing stored under either key, the answer is Message Unavailable
    // for the frame the requester named.
    feed(
        &mut engine,
        &direct_envelope(),
        None,
        &resend_request(0, false),
        20_000,
    );
    let outputs = drain(&mut engine);
    let Some(Drained::LookupOutbound { request_id, .. }) = outputs
        .iter()
        .find(|output| matches!(output, Drained::LookupOutbound { .. }))
    else {
        panic!("expected a lookup");
    };
    engine.archive_result(*request_id, ArchiveResult::Unknown, 20_010);
    let outputs = drain(&mut engine);
    let Some(Drained::LookupOutbound { request_id, .. }) = outputs
        .iter()
        .find(|output| matches!(output, Drained::LookupOutbound { .. }))
    else {
        panic!("expected the fragment-zero lookup");
    };
    engine.archive_result(*request_id, ArchiveResult::Unknown, 20_020);
    let outputs = drain(&mut engine);
    let Some(Drained::Transmit { payload, .. }) = outputs
        .iter()
        .find(|output| matches!(output, Drained::Transmit { .. }))
    else {
        panic!("expected Message Unavailable");
    };
    let answer = umsh_text::parse_text_message(payload).unwrap();
    assert_eq!(answer.message_type, MessageType::MessageUnavailable);
    assert_eq!(answer.sequence, Some(MessageSequence::unfragmented(0)));
}

#[test]
fn resend_service_answers_found_and_unavailable() {
    let mut engine = engine();
    engine
        .compose(
            direct_conv(),
            1,
            ComposeIntent::Text {
                body: "keep",
                status: false,
            },
            0,
        )
        .unwrap();
    let outputs = drain(&mut engine);
    let Drained::Transmit {
        payload: archived, ..
    } = &outputs[2]
    else {
        panic!("expected transmit");
    };
    let archived = archived.clone();

    // Request for ID 0: engine asks the platform's archive.
    feed(
        &mut engine,
        &direct_envelope(),
        None,
        &resend_request(0, false),
        1_000,
    );
    let outputs = drain(&mut engine);
    let Drained::LookupOutbound {
        request_id,
        conversation,
        sequence,
    } = outputs
        .iter()
        .find(|output| matches!(output, Drained::LookupOutbound { .. }))
        .unwrap()
    else {
        unreachable!()
    };
    assert_eq!(*conversation, direct_conv());
    assert_eq!(*sequence, MessageSequence::unfragmented(0));

    engine.archive_result(
        *request_id,
        ArchiveResult::Found { payload: &archived },
        1_010,
    );
    let outputs = drain(&mut engine);
    let Drained::Transmit {
        destination,
        payload,
    } = outputs
        .iter()
        .find(|output| matches!(output, Drained::Transmit { .. }))
        .unwrap()
    else {
        unreachable!()
    };
    assert_eq!(*destination, Destination::Peer(PEER));
    assert_eq!(*payload, archived, "resend preserves the original payload");

    // A repeat within the coalescing window is ignored.
    feed(
        &mut engine,
        &direct_envelope(),
        None,
        &resend_request(0, false),
        2_000,
    );
    let outputs = drain(&mut engine);
    assert!(outputs.iter().any(|output| matches!(
        output,
        Drained::Diagnostic(Diagnostic::CoalescedResend { .. })
    )));
    assert!(
        !outputs
            .iter()
            .any(|output| matches!(output, Drained::LookupOutbound { .. }))
    );

    // An ID this node never assigned goes unanswered: no lookup, nothing
    // sent.
    feed(
        &mut engine,
        &direct_envelope(),
        None,
        &resend_request(9, false),
        3_000,
    );
    let outputs = drain(&mut engine);
    assert!(outputs.iter().any(|output| matches!(
        output,
        Drained::Diagnostic(Diagnostic::UnsentResend { message_id: 9 })
    )));
    assert!(!outputs.iter().any(|output| matches!(
        output,
        Drained::LookupOutbound { .. } | Drained::Transmit { .. }
    )));

    // An ID it did assign, which the archive no longer knows: Message
    // Unavailable, closing the requester's gap.
    feed(
        &mut engine,
        &direct_envelope(),
        None,
        &resend_request(0, false),
        20_000,
    );
    let outputs = drain(&mut engine);
    let Drained::LookupOutbound { request_id, .. } = outputs
        .iter()
        .find(|output| matches!(output, Drained::LookupOutbound { .. }))
        .unwrap()
    else {
        unreachable!()
    };
    engine.archive_result(*request_id, ArchiveResult::Unknown, 20_010);
    // The 1-byte request is tried once more, for fragment zero.
    let outputs = drain(&mut engine);
    let Drained::LookupOutbound { request_id, .. } = outputs
        .iter()
        .find(|output| matches!(output, Drained::LookupOutbound { .. }))
        .unwrap()
    else {
        unreachable!()
    };
    engine.archive_result(*request_id, ArchiveResult::Unknown, 20_020);
    let outputs = drain(&mut engine);
    let response = outputs
        .iter()
        .find_map(|output| match output {
            Drained::Transmit { payload, .. } => Some(parse_payload(payload)),
            _ => None,
        })
        .expect("unavailable response");
    assert_eq!(response.message_type, MessageType::MessageUnavailable);
    assert_eq!(response.sequence, Some(MessageSequence::unfragmented(0)));

    // Past the resend window, the same ID goes unanswered.
    let late = EngineConfig::default().resend_window_ms + 1;
    feed(
        &mut engine,
        &direct_envelope(),
        None,
        &resend_request(0, false),
        late,
    );
    let outputs = drain(&mut engine);
    assert!(outputs.iter().any(|output| matches!(
        output,
        Drained::Diagnostic(Diagnostic::UnsentResend { message_id: 0 })
    )));
    assert!(!outputs.iter().any(|output| matches!(
        output,
        Drained::LookupOutbound { .. } | Drained::Transmit { .. }
    )));
}

#[test]
fn group_resend_returns_by_multicast() {
    let mut engine = engine();
    engine
        .compose(
            group_conv(),
            1,
            ComposeIntent::Text {
                body: "grp",
                status: false,
            },
            0,
        )
        .unwrap();
    drain(&mut engine);

    // Request arrives by group-unicast with the group flag: it selects the
    // group archive, and the response is re-multicast to the group.
    let unicast = Envelope {
        path: DeliveryPath::GroupUnicast,
        conversation: ConversationKey::GroupDirect {
            group: GROUP,
            peer: PEER,
        },
        sender: SenderScope::Peer(PEER),
    };
    feed(&mut engine, &unicast, None, &resend_request(0, true), 1_000);
    let outputs = drain(&mut engine);
    let Drained::LookupOutbound {
        request_id,
        conversation,
        ..
    } = outputs
        .iter()
        .find(|output| matches!(output, Drained::LookupOutbound { .. }))
        .unwrap()
    else {
        unreachable!()
    };
    assert_eq!(
        *conversation,
        group_conv(),
        "flag selects the group archive"
    );

    engine.archive_result(*request_id, ArchiveResult::Evicted, 1_010);
    let outputs = drain(&mut engine);
    let Drained::Transmit { destination, .. } = outputs
        .iter()
        .find(|output| matches!(output, Drained::Transmit { .. }))
        .unwrap()
    else {
        unreachable!()
    };
    assert_eq!(*destination, Destination::Group(GROUP));
}

#[test]
fn wrong_stream_request_is_kept_separate() {
    let mut engine = engine();
    // Compose only in the group-direct conversation.
    let direct = ConversationKey::GroupDirect {
        group: GROUP,
        peer: PEER,
    };
    engine
        .compose(
            direct,
            1,
            ComposeIntent::Text {
                body: "cd",
                status: false,
            },
            0,
        )
        .unwrap();
    // And in the group, so that the group stream has an ID 0 to serve.
    engine
        .compose(
            group_conv(),
            2,
            ComposeIntent::Text {
                body: "grp",
                status: false,
            },
            0,
        )
        .unwrap();
    drain(&mut engine);

    // A flagged (group) request for the same numeric ID selects the group
    // stream, not the group-direct stream.
    let unicast = Envelope {
        path: DeliveryPath::GroupUnicast,
        conversation: direct,
        sender: SenderScope::Peer(PEER),
    };
    feed(&mut engine, &unicast, None, &resend_request(0, true), 1_000);
    let outputs = drain(&mut engine);
    let Drained::LookupOutbound { conversation, .. } = outputs
        .iter()
        .find(|output| matches!(output, Drained::LookupOutbound { .. }))
        .unwrap()
    else {
        unreachable!()
    };
    assert_eq!(*conversation, group_conv());
}

#[test]
fn destinations_follow_conversation_delivery_mode() {
    assert_eq!(destination_for(&direct_conv()), Destination::Peer(PEER));
    assert_eq!(destination_for(&group_conv()), Destination::Group(GROUP));
    assert_eq!(
        destination_for(&ConversationKey::GroupDirect {
            group: GROUP,
            peer: PEER
        }),
        Destination::GroupPeer {
            group: GROUP,
            peer: PEER
        }
    );
    assert_eq!(
        destination_for(&ConversationKey::Room { room: PEER }),
        Destination::Peer(PEER)
    );
}

// ---------------------------------------------------------------------
// Review regressions (2026-07-17)
// ---------------------------------------------------------------------

#[test]
fn oversized_fragment_is_salvaged_as_unavailable() {
    let mut engine = engine();

    // Fragment zero announces the assembly.
    feed_fragment(&mut engine, 0, 0, 3, b"AB ", 0);
    let outputs = drain(&mut engine);
    assert!(outputs.iter().any(|output| matches!(
        output,
        Drained::Insert { body, .. } if body == "AB …"
    )));

    // An oversized fragment 1 marks only itself unavailable; the message
    // survives and the remaining fragment stays independently repairable.
    let body = [b'a'; 200];
    let payload = fragment_msg(0, 1, 3, &body);
    engine
        .receive(&direct_envelope(), None, &payload, 1)
        .expect("syntactically valid; salvaged by the engine, not rejected");
    let outputs = drain(&mut engine);
    assert!(outputs.iter().any(|output| matches!(
        output,
        Drained::Diagnostic(Diagnostic::OversizedFragment {
            message_id: 0,
            fragment: 1,
        })
    )));
    assert!(
        outputs.iter().any(|output| matches!(
            output,
            Drained::UpdateBody { body, status, .. }
                if body == "AB …" && gaps(status) == [(3, false)]
        )),
        "some of the gap can still come: {outputs:?}"
    );

    // The last valid fragment settles the slot: final render, no TTL wait.
    feed_fragment(&mut engine, 0, 2, 3, b"CD", 2);
    let outputs = drain(&mut engine);
    assert!(
        outputs.iter().any(|output| matches!(
            output,
            Drained::UpdateBody {
                body,
                status: status @ CompletionStatus::Partial {
                    finalized: true,
                    ..
                },
                ..
            } if body == "AB …CD" && gaps(status) == [(3, true)]
        )),
        "settled salvage finalizes with the valid fragments intact: {outputs:?}"
    );

    // No repair ever fires for the oversized fragment.
    engine.tick(60_000);
    let outputs = drain(&mut engine);
    assert!(
        !outputs
            .iter()
            .any(|output| matches!(output, Drained::Transmit { .. })),
        "no repair request for an unavailable-marked fragment: {outputs:?}"
    );
}

#[test]
fn oversized_fragment_zero_still_contributes_its_options() {
    let mut engine = engine();
    // The continuation arrives first; the assembly stays unannounced.
    feed_fragment(&mut engine, 0, 1, 2, b"tail", 0);
    drain(&mut engine);

    // Fragment zero has valid, authenticated options but an oversized body.
    let big = [b'x'; 200];
    let mut first = TextMessage::basic("");
    first.sequence = Some(MessageSequence {
        message_id: 0,
        fragment: Some(Fragment { index: 0, count: 2 }),
    });
    first.sender_handle = Some("alice");
    first.body = &big;
    let mut buffer = [0u8; 512];
    let len = codec::encode(&first, &mut buffer).unwrap();
    engine
        .receive(&direct_envelope(), None, &buffer[..len], 1)
        .expect("oversized fragment zero is salvaged");
    let outputs = drain(&mut engine);

    let Some(Drained::Insert {
        sender_handle,
        body,
        status,
        ..
    }) = outputs
        .iter()
        .find(|output| matches!(output, Drained::Insert { .. }))
    else {
        panic!("metadata from the oversized fragment zero should announce: {outputs:?}");
    };
    assert_eq!(sender_handle.as_deref(), Some("alice"));
    assert_eq!(body, "…tail");
    assert_eq!(gaps(status), [(0, true)]);
    // Settled immediately: fragment 0 unavailable, fragment 1 present.
    assert!(
        outputs.iter().any(|output| matches!(
            output,
            Drained::UpdateBody {
                status: CompletionStatus::Partial {
                    finalized: true,
                    ..
                },
                ..
            }
        )),
        "{outputs:?}"
    );
}

#[test]
fn sequence_reset_on_continuation_is_ignored() {
    let mut engine = engine();
    feed(
        &mut engine,
        &direct_envelope(),
        None,
        &{
            let mut message = TextMessage::basic("");
            message.sequence = Some(MessageSequence {
                message_id: 0,
                fragment: Some(Fragment { index: 0, count: 2 }),
            });
            message.body = b"first ";
            message
        },
        0,
    );
    drain(&mut engine);

    // A malformed continuation carrying Sequence Reset must not destroy the
    // in-progress assembly.
    let mut continuation = TextMessage::basic("");
    continuation.sequence = Some(MessageSequence {
        message_id: 0,
        fragment: Some(Fragment { index: 1, count: 2 }),
    });
    continuation.sequence_reset = true;
    continuation.body = b"second";
    feed(&mut engine, &direct_envelope(), None, &continuation, 10);
    let outputs = drain(&mut engine);

    assert!(
        outputs.iter().any(|output| matches!(
            output,
            Drained::UpdateBody { body, status: CompletionStatus::Complete, .. }
                if body == "first second"
        )),
        "assembly must complete despite the stray reset flag: {outputs:?}"
    );
    assert!(outputs.iter().any(|output| matches!(
        output,
        Drained::Diagnostic(Diagnostic::IgnoredContinuationMetadata { message_id: 0 })
    )));
}

#[test]
fn fragment_zero_metadata_survives_reassembly() {
    let mut engine = engine();
    // A handle longer than any retention bound: it must arrive untruncated,
    // exactly as it would for an unfragmented message.
    let handle = "a".repeat(70);
    let mut first = TextMessage::basic("");
    first.sequence = Some(MessageSequence {
        message_id: 0,
        fragment: Some(Fragment { index: 0, count: 2 }),
    });
    first.sender_handle = Some(&handle);
    first.bg_color = Some([0x10, 0x20, 0x30]);
    first.text_color = Some([0xEE, 0xEE, 0xEE]);
    first.body = b"hello ";
    feed(&mut engine, &direct_envelope(), None, &first, 0);
    let outputs = drain(&mut engine);

    let Some(Drained::Insert {
        sender_handle,
        bg_color,
        text_color,
        ..
    }) = outputs
        .iter()
        .find(|output| matches!(output, Drained::Insert { .. }))
    else {
        panic!("fragment zero should announce the message: {outputs:?}");
    };
    assert_eq!(sender_handle.as_deref(), Some(handle.as_str()));
    assert_eq!(*bg_color, Some([0x10, 0x20, 0x30]));
    assert_eq!(*text_color, Some([0xEE, 0xEE, 0xEE]));
}

#[test]
fn fully_unavailable_run_renders_unavailable_before_settling() {
    let mut engine = engine();
    feed_fragment(&mut engine, 0, 0, 4, b"a", 0);
    feed_fragment(&mut engine, 0, 2, 4, b"c", 1);
    drain(&mut engine);

    // Fragment 1 is disclaimed while fragment 3 is still repairable.
    let mut unavailable = TextMessage::basic("");
    unavailable.message_type = MessageType::MessageUnavailable;
    unavailable.sequence = Some(MessageSequence {
        message_id: 0,
        fragment: Some(Fragment { index: 1, count: 4 }),
    });
    feed(&mut engine, &direct_envelope(), None, &unavailable, 10);
    let outputs = drain(&mut engine);

    let Some(Drained::UpdateBody { body, status, .. }) = outputs
        .iter()
        .find(|output| matches!(output, Drained::UpdateBody { .. }))
    else {
        panic!("the disclaimed fragment should rerender the message: {outputs:?}");
    };
    assert_eq!(body, "a…c…");
    assert_eq!(
        gaps(status),
        [(1, true), (5, false)],
        "the disclaimed gap is told apart from the one that can still come"
    );
    assert!(matches!(
        status,
        CompletionStatus::Partial {
            finalized: false,
            ..
        }
    ));
}

/// A stream displaced past what the engine remembers continues from the
/// stored checkpoint it is given at compose, rather than resetting.
#[test]
fn a_recalled_checkpoint_continues_a_forgotten_stream() {
    let mut engine = engine();
    let forgotten = ConversationKey::Direct {
        peer: PublicKey([0xEE; 32]),
    };
    let text = |body| ComposeIntent::Text {
        body,
        status: false,
    };
    // More conversations than the 8 active and 24 cold streams together.
    for index in 0..40u8 {
        let conversation = ConversationKey::Direct {
            peer: PublicKey([index + 1; 32]),
        };
        engine
            .compose(conversation, u32::from(index), text("x"), u64::from(index))
            .unwrap();
        drain(&mut engine);
    }
    let stored = umsh_text::engine::StreamCheckpoint {
        conversation: forgotten,
        next_id: 42,
        epoch: 7,
    };
    engine.recall(&stored);
    engine.compose(forgotten, 99, text("again"), 1_000).unwrap();
    let outputs = drain(&mut engine);
    let Drained::Transmit { payload, .. } = outputs
        .iter()
        .find(|output| matches!(output, Drained::Transmit { .. }))
        .unwrap()
    else {
        unreachable!()
    };
    let message = parse_payload(payload);
    assert_eq!(message.sequence, Some(MessageSequence::unfragmented(42)));
    assert!(!message.sequence_reset, "the stored sequence goes on");

    // A conversation the engine still remembers ignores a stale hint.
    engine.recall(&umsh_text::engine::StreamCheckpoint {
        next_id: 3,
        ..stored
    });
    engine.compose(forgotten, 100, text("more"), 1_001).unwrap();
    let outputs = drain(&mut engine);
    let Drained::Transmit { payload, .. } = outputs
        .iter()
        .find(|output| matches!(output, Drained::Transmit { .. }))
        .unwrap()
    else {
        unreachable!()
    };
    assert_eq!(
        parse_payload(payload).sequence,
        Some(MessageSequence::unfragmented(43))
    );
}

/// An engine started again takes back one of its messages by wire ID
/// only while the restored stream still maps it: in the same epoch, with
/// no more messages since than the stream maps, and once.
#[test]
fn a_restored_stream_takes_back_its_recent_messages() {
    let conversation = ConversationKey::Direct {
        peer: PublicKey([0x44; 32]),
    };
    let mut engine = engine();
    engine.restore(
        &[umsh_text::engine::StreamCheckpoint {
            conversation,
            next_id: 20,
            epoch: 3,
        }],
        0,
    );
    assert_eq!(engine.adopt(conversation, 19, 2, 0), None, "another epoch");
    assert_eq!(engine.adopt(conversation, 20, 3, 0), None, "never sent");
    assert_eq!(engine.adopt(conversation, 3, 3, 0), None, "too far back");
    let handle = engine
        .adopt(conversation, 4, 3, 0)
        .expect("the oldest mapped");
    assert_eq!(engine.adopt(conversation, 4, 3, 0), None, "already held");
    let key = umsh_text::engine::ArchiveKey {
        conversation,
        message_id: 4,
        fragment: None,
    };
    assert!(engine.retransmit(&key, handle, b"archived"));

    let unknown = ConversationKey::Direct {
        peer: PublicKey([0x45; 32]),
    };
    assert_eq!(engine.adopt(unknown, 255, 0, 0), None, "no continuity");
}

#[test]
fn outbound_continuity_survives_eviction_and_deep_restore() {
    let mut engine = engine();
    let conversations: Vec<ConversationKey> = (0..10)
        .map(|index| ConversationKey::Direct {
            peer: PublicKey([index as u8 + 1; 32]),
        })
        .collect();
    let checkpoints: Vec<umsh_text::engine::StreamCheckpoint> = conversations
        .iter()
        .enumerate()
        .map(
            |(index, conversation)| umsh_text::engine::StreamCheckpoint {
                conversation: *conversation,
                next_id: index as u8 + 10,
                epoch: 1,
            },
        )
        .collect();
    // More checkpoints than the active-stream capacity of 8.
    engine.restore(&checkpoints, 0);

    // The deepest checkpoint is honored.
    engine
        .compose(
            conversations[9],
            1,
            ComposeIntent::Text {
                body: "x",
                status: false,
            },
            0,
        )
        .unwrap();
    let outputs = drain(&mut engine);
    let Drained::Transmit { payload, .. } = outputs
        .iter()
        .find(|output| matches!(output, Drained::Transmit { .. }))
        .unwrap()
    else {
        unreachable!()
    };
    let message = parse_payload(payload);
    assert_eq!(message.sequence, Some(MessageSequence::unfragmented(19)));
    assert!(
        !message.sequence_reset,
        "restored continuity needs no reset"
    );

    // Activate enough other conversations to evict conversation 9.
    for (index, conversation) in conversations[..9].iter().enumerate() {
        engine
            .compose(
                *conversation,
                index as u32,
                ComposeIntent::Text {
                    body: "y",
                    status: false,
                },
                100 + index as u64,
            )
            .unwrap();
        drain(&mut engine);
    }

    // The evicted stream resumes its persisted sequence instead of resetting.
    engine
        .compose(
            conversations[9],
            2,
            ComposeIntent::Text {
                body: "z",
                status: false,
            },
            1_000,
        )
        .unwrap();
    let outputs = drain(&mut engine);
    let Drained::Transmit { payload, .. } = outputs
        .iter()
        .find(|output| matches!(output, Drained::Transmit { .. }))
        .unwrap()
    else {
        unreachable!()
    };
    let message = parse_payload(payload);
    assert_eq!(message.sequence, Some(MessageSequence::unfragmented(20)));
    assert!(
        !message.sequence_reset,
        "an evicted stream must not reset when its continuity was stashed"
    );
}

#[test]
fn complete_reassembly_with_invalid_utf8_is_diagnosed() {
    let mut engine = engine();
    feed_fragment(&mut engine, 0, 0, 2, b"ok\xFF", 0);
    drain(&mut engine);
    feed_fragment(&mut engine, 0, 1, 2, b"end", 1);
    let outputs = drain(&mut engine);

    assert!(outputs.iter().any(|output| matches!(
        output,
        Drained::Diagnostic(Diagnostic::ReassembledInvalidUtf8 { message_id: 0 })
    )));
    assert!(
        outputs.iter().any(|output| matches!(
            output,
            Drained::UpdateBody { body, status: CompletionStatus::Complete, .. }
                if body == "ok\u{FFFD}end"
        )),
        "the complete body renders lossily alongside the diagnostic: {outputs:?}"
    );
}

/// Encode and feed one fragment of `id` on the direct conversation.
fn feed_fragment(engine: &mut TestEngine, id: u8, index: u8, count: u8, body: &[u8], now_ms: u64) {
    let payload = fragment_msg(id, index, count, body);
    engine
        .receive(&direct_envelope(), None, &payload, now_ms)
        .expect("fragment should validate");
}

// ---------------------------------------------------------------------
// Resend coalescing around this node's own transmissions
// ---------------------------------------------------------------------

/// A resend request for a frame that just physically left this node is
/// coalesced instead of answered: on a slow serialized link, the requester's
/// patience can lapse while the original is still queued or in flight.
#[test]
fn resend_request_for_recently_transmitted_frame_is_coalesced() {
    let mut engine = engine();
    let body = "z".repeat(400); // three fragments
    engine
        .compose(
            direct_conv(),
            1,
            ComposeIntent::Text {
                body: &body,
                status: false,
            },
            0,
        )
        .unwrap();
    let mut frames = Vec::new();
    while let Some(output) = engine.poll_output() {
        if let Output::Transmit(tx) = output
            && let Some(archive) = tx.archive
        {
            frames.push((tx.transmission_id, archive));
        }
    }
    assert_eq!(frames.len(), 3);

    // Fragment 1 physically leaves the radio at t=5s but has no delivery
    // report yet: it is still in flight.
    let (transmission_id, archive) = frames[1];
    engine.transmit_update(transmission_id, DeliveryState::Sent, 5_000);
    drain(&mut engine);

    let mut request = TextMessage::basic("");
    request.message_type = MessageType::ResendRequest;
    request.sequence = Some(MessageSequence {
        message_id: archive.message_id,
        fragment: Some(Fragment { index: 1, count: 3 }),
    });

    // While the frame is in flight: no archive lookup.
    feed(&mut engine, &direct_envelope(), None, &request, 6_000);
    let outputs = drain(&mut engine);
    assert!(
        !outputs
            .iter()
            .any(|output| matches!(output, Drained::LookupOutbound { .. })),
        "request for a just-transmitted frame must be coalesced: {outputs:?}"
    );
    assert!(outputs.iter().any(|output| matches!(
        output,
        Drained::Diagnostic(Diagnostic::CoalescedResend { .. })
    )));

    // Once the delivery report retires the frame, the request is served.
    engine.transmit_update(transmission_id, DeliveryState::Acked, 7_000);
    drain(&mut engine);
    feed(&mut engine, &direct_envelope(), None, &request, 60_000);
    let outputs = drain(&mut engine);
    assert!(
        outputs
            .iter()
            .any(|output| matches!(output, Drained::LookupOutbound { .. })),
        "a late request must still reach the archive: {outputs:?}"
    );
}

/// `Sent` retires a multicast, because nothing will ever ack one.
///
/// The in-flight guard above is meant to last as long as the frame is
/// genuinely queued on our own radio. A multicast gets one report and no
/// acknowledgment ever, so a frame that only retires on `Acked` stays in
/// flight for good and this node refuses every resend request for it—the
/// one thing a group member has no other way to recover from.
#[test]
fn a_multicast_retires_from_flight_on_its_only_report() {
    let mut engine = engine();
    let body = "z".repeat(400); // three fragments
    engine
        .compose(
            group_conv(),
            1,
            ComposeIntent::Text {
                body: &body,
                status: false,
            },
            0,
        )
        .unwrap();
    let mut frames = Vec::new();
    while let Some(output) = engine.poll_output() {
        if let Output::Transmit(tx) = output
            && let Some(archive) = tx.archive
        {
            frames.push((tx.transmission_id, archive));
        }
    }
    assert_eq!(frames.len(), 3);

    // Fragment 1 leaves the radio. This is the last report it will ever
    // draw: a multicast has nobody to acknowledge it.
    let (transmission_id, archive) = frames[1];
    engine.transmit_update(transmission_id, DeliveryState::Sent, 5_000);
    drain(&mut engine);

    // A member's request arrives group-unicast, flagged as a group resend.
    let unicast = Envelope {
        path: DeliveryPath::GroupUnicast,
        conversation: ConversationKey::GroupDirect {
            group: GROUP,
            peer: PEER,
        },
        sender: SenderScope::Peer(PEER),
    };
    let request = |index: u8| {
        let mut request = TextMessage::basic("");
        request.message_type = MessageType::ResendRequest;
        request.group_resend = true;
        request.sequence = Some(MessageSequence {
            message_id: archive.message_id,
            fragment: Some(Fragment { index, count: 3 }),
        });
        request
    };

    feed(&mut engine, &unicast, None, &request(1), 6_000);
    let outputs = drain(&mut engine);
    assert!(
        outputs
            .iter()
            .any(|output| matches!(output, Drained::LookupOutbound { .. })),
        "a reported multicast must be servable: {outputs:?}"
    );

    // Fragment 2 has drawn no report at all, so it really is still queued
    // behind fragment 1—that request is coalesced, as before.
    feed(&mut engine, &unicast, None, &request(2), 6_000);
    let outputs = drain(&mut engine);
    assert!(
        outputs.iter().any(|output| matches!(
            output,
            Drained::Diagnostic(Diagnostic::CoalescedResend { .. })
        )),
        "an unreported frame is still in flight: {outputs:?}"
    );
}

/// Concurrent resend requests for one frame share a single outstanding
/// archive lookup.
#[test]
fn duplicate_resend_requests_share_one_lookup() {
    let mut engine = engine();
    engine
        .compose(
            direct_conv(),
            1,
            ComposeIntent::Text {
                body: "hello",
                status: false,
            },
            0,
        )
        .unwrap();
    drain(&mut engine);

    let request = resend_request(0, false);
    feed(&mut engine, &direct_envelope(), None, &request, 1_000);
    feed(&mut engine, &direct_envelope(), None, &request, 1_100);
    let outputs = drain(&mut engine);
    assert_eq!(
        outputs
            .iter()
            .filter(|output| matches!(output, Drained::LookupOutbound { .. }))
            .count(),
        1,
        "second request must coalesce onto the outstanding lookup: {outputs:?}"
    );
    assert!(outputs.iter().any(|output| matches!(
        output,
        Drained::Diagnostic(Diagnostic::CoalescedResend { .. })
    )));
}

// ---------------------------------------------------------------------
// Missing fragments asked for by a person
// ---------------------------------------------------------------------

/// Fragment `index` of the member's three-fragment message 5.
fn member_fragment(engine: &mut TestEngine, key: Option<PublicKey>, index: u8, now_ms: u64) {
    let body: &[u8] = [b"aaa".as_slice(), b"bbb", b"ccc"][usize::from(index)];
    engine
        .receive(
            &group_envelope(),
            key,
            &fragment_msg(5, index, 3, body),
            now_ms,
        )
        .unwrap();
}

/// The handle the partial message 5 was shown under.
fn shown_handle(outputs: &[Drained]) -> MessageHandle {
    outputs
        .iter()
        .find_map(|output| match output {
            Drained::Insert {
                handle,
                wire_id: Some(5),
                presence: Presence::Present,
                ..
            } => Some(*handle),
            _ => None,
        })
        .expect("message 5 was shown")
}

/// Where a partial body's gaps are, and whether each is unavailable.
fn gaps(status: &CompletionStatus) -> Vec<(u16, bool)> {
    match status {
        CompletionStatus::Complete => Vec::new(),
        CompletionStatus::Partial { gaps, .. } => {
            gaps.iter().map(|gap| (gap.at, gap.unavailable)).collect()
        }
    }
}

/// The member's message 5, as a platform stores it with only its first
/// fragment shown.
fn member_partial(lead: &str, age_ms: u64) -> PartialMessage<'_> {
    PartialMessage {
        conversation: group_conv(),
        sender: SenderScope::ClaimedMember(MEMBER_HINT),
        sender_key: Some(MEMBER_KEY),
        message_id: 5,
        epoch: 0,
        count: 3,
        present: 1,
        age_ms,
        newest_id: Some(5),
        lead,
    }
}

/// The fragments the requests in `outputs` ask for, in order.
fn asked(outputs: &[Drained]) -> Vec<u8> {
    outputs
        .iter()
        .filter_map(|output| match output {
            Drained::Transmit { payload, .. } => parse_payload(payload)
                .sequence
                .and_then(|sequence| sequence.fragment)
                .map(|fragment| fragment.index),
            _ => None,
        })
        .collect()
}

/// Tick every two seconds from `from_ms` to `to_ms`, gathering what comes.
fn tick_through(engine: &mut TestEngine, from_ms: u64, to_ms: u64) -> Vec<Drained> {
    let mut outputs = Vec::new();
    let mut now = from_ms;
    while now <= to_ms {
        engine.tick(now);
        outputs.extend(drain(engine));
        now += 2_000;
    }
    outputs
}

fn finished(outputs: &[Drained]) -> Vec<(MessageHandle, MissingOutcome)> {
    outputs
        .iter()
        .filter_map(|output| match output {
            Drained::Event(Event::MissingRequestFinished { handle, outcome }) => {
                Some((*handle, *outcome))
            }
            _ => None,
        })
        .collect()
}

fn final_body(outputs: &[Drained], handle: MessageHandle) -> Option<(String, CompletionStatus)> {
    outputs.iter().rev().find_map(|output| match output {
        Drained::UpdateBody {
            handle: updated,
            body,
            status,
            ..
        } if *updated == handle => Some((body.clone(), *status)),
        _ => None,
    })
}

#[test]
fn one_request_asks_a_quiet_member_for_every_missing_part() {
    let mut engine = engine();
    member_fragment(&mut engine, Some(MEMBER_KEY), 0, 0);
    let handle = shown_handle(&drain(&mut engine));
    // A member that never spoke here asks for nothing on its own.
    assert!(asked(&tick_through(&mut engine, 0, 20_000)).is_empty());

    let partial = member_partial("aaa", 20_000);
    assert_eq!(
        engine.missing_offer(&partial, Some(handle), 20_000),
        MissingOffer::Ask
    );
    assert_eq!(
        engine.request_missing(&partial, Some(handle), 20_000),
        Ok(handle)
    );
    assert_eq!(
        engine.missing_offer(&partial, Some(handle), 20_000),
        MissingOffer::InProgress
    );
    let outputs = tick_through(&mut engine, 20_000, 26_000);
    assert_eq!(asked(&outputs), vec![1, 2], "each missing part, once");
    let request = outputs
        .iter()
        .find_map(|output| match output {
            Drained::Transmit {
                destination,
                payload,
            } => Some((*destination, parse_payload(payload))),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        request.0,
        Destination::GroupPeer {
            group: GROUP,
            peer: MEMBER_KEY
        }
    );
    assert!(request.1.group_resend);

    member_fragment(&mut engine, None, 1, 27_000);
    member_fragment(&mut engine, None, 2, 27_500);
    let outputs = drain(&mut engine);
    assert_eq!(
        final_body(&outputs, handle),
        Some(("aaabbbccc".into(), CompletionStatus::Complete))
    );
    assert_eq!(finished(&outputs), vec![(handle, MissingOutcome::Complete)]);
}

#[test]
fn asking_again_retries_parts_whose_repair_ran_out() {
    let mut engine = engine();
    let envelope = direct_envelope();
    engine
        .receive(&envelope, None, &fragment_msg(5, 0, 2, b"aaa"), 0)
        .unwrap();
    let handle = shown_handle(&drain(&mut engine));
    // Automatic repair asks four times, then gives up on the part.
    assert_eq!(asked(&tick_through(&mut engine, 0, 60_000)), vec![1; 4]);
    assert!(asked(&tick_through(&mut engine, 62_000, 70_000)).is_empty());

    let partial = PartialMessage {
        conversation: direct_conv(),
        sender: SenderScope::Peer(PEER),
        sender_key: Some(PEER),
        count: 2,
        ..member_partial("aaa", 70_000)
    };
    assert_eq!(
        engine.request_missing(&partial, Some(handle), 70_000),
        Ok(handle)
    );
    assert_eq!(asked(&tick_through(&mut engine, 70_000, 80_000)), vec![1]);
}

#[test]
fn a_message_given_up_on_is_fetched_again_without_moving_its_stream() {
    let mut engine = engine();
    member_fragment(&mut engine, Some(MEMBER_KEY), 0, 0);
    let handle = shown_handle(&drain(&mut engine));
    let outputs = tick_through(&mut engine, 0, 100_000);
    assert!(matches!(
        final_body(&outputs, handle),
        Some((
            _,
            CompletionStatus::Partial {
                finalized: true,
                ..
            }
        ))
    ));

    let partial = member_partial("aaa", 100_000);
    assert_eq!(
        engine.request_missing(&partial, Some(handle), 100_000),
        Ok(handle)
    );
    let outputs = tick_through(&mut engine, 100_000, 106_000);
    assert_eq!(
        asked(&outputs),
        vec![0, 1, 2],
        "every part, as the shown one cannot be split"
    );
    for index in 0..3 {
        member_fragment(&mut engine, None, index, 107_000);
    }
    let outputs = drain(&mut engine);
    assert_eq!(
        final_body(&outputs, handle),
        Some(("aaabbbccc".into(), CompletionStatus::Complete))
    );
    assert_eq!(finished(&outputs), vec![(handle, MissingOutcome::Complete)]);
    assert!(
        !outputs
            .iter()
            .any(|output| matches!(output, Drained::Insert { .. })),
        "the message is not shown twice"
    );

    // The stream still stands at 5: the next message leaves no gap.
    feed(
        &mut engine,
        &group_envelope(),
        None,
        &sequenced(6, "next"),
        108_000,
    );
    assert!(!drain(&mut engine).iter().any(|output| matches!(
        output,
        Drained::Insert {
            presence: Presence::GapIdle | Presence::GapPending,
            ..
        }
    )));
}

#[test]
fn a_message_of_an_earlier_session_is_fetched_under_a_new_handle() {
    let mut engine = engine();
    let partial = member_partial("aaa", 60_000);
    let handle = engine.request_missing(&partial, None, 0).unwrap();
    let outputs = tick_through(&mut engine, 0, 6_000);
    assert_eq!(asked(&outputs), vec![0, 1, 2]);
    for index in 0..3 {
        member_fragment(&mut engine, Some(MEMBER_KEY), index, 7_000);
    }
    let outputs = drain(&mut engine);
    assert_eq!(
        final_body(&outputs, handle),
        Some(("aaabbbccc".into(), CompletionStatus::Complete))
    );
    // Answers arriving late are not a message of their own.
    member_fragment(&mut engine, Some(MEMBER_KEY), 1, 8_000);
    assert!(
        !drain(&mut engine)
            .iter()
            .any(|output| matches!(output, Drained::Insert { .. }))
    );
    // And none of it set where the stream stands.
    feed(
        &mut engine,
        &group_envelope(),
        None,
        &sequenced(9, "next"),
        9_000,
    );
    feed(
        &mut engine,
        &group_envelope(),
        None,
        &sequenced(10, "next"),
        9_000,
    );
    assert!(!drain(&mut engine).iter().any(|output| matches!(
        output,
        Drained::Insert {
            presence: Presence::GapIdle | Presence::GapPending,
            ..
        }
    )));
}

#[test]
fn what_comes_back_must_be_the_message_shown() {
    let mut engine = engine();
    let partial = member_partial("zzz", 60_000);
    let handle = engine.request_missing(&partial, None, 0).unwrap();
    tick_through(&mut engine, 0, 6_000);
    for index in 0..3 {
        member_fragment(&mut engine, Some(MEMBER_KEY), index, 7_000);
    }
    let outputs = drain(&mut engine);
    assert_eq!(final_body(&outputs, handle), None);
    assert_eq!(finished(&outputs), vec![(handle, MissingOutcome::Differs)]);
}

#[test]
fn a_fetch_never_shows_less_than_was_shown() {
    let mut engine = engine();
    let partial = member_partial("aaa", 60_000);
    let handle = engine.request_missing(&partial, None, 0).unwrap();
    tick_through(&mut engine, 0, 6_000);
    // Only a part that was not shown comes, without the one that was.
    member_fragment(&mut engine, Some(MEMBER_KEY), 1, 7_000);
    let outputs = tick_through(&mut engine, 8_000, 40_000);
    assert_eq!(final_body(&outputs, handle), None);
    assert_eq!(
        finished(&outputs),
        vec![(handle, MissingOutcome::NoImprovement)]
    );
}

#[test]
fn a_fetch_that_adds_parts_shows_them() {
    let mut engine = engine();
    let partial = member_partial("aaa", 60_000);
    let handle = engine.request_missing(&partial, None, 0).unwrap();
    tick_through(&mut engine, 0, 6_000);
    member_fragment(&mut engine, Some(MEMBER_KEY), 0, 7_000);
    member_fragment(&mut engine, Some(MEMBER_KEY), 1, 7_000);
    let outputs = tick_through(&mut engine, 8_000, 40_000);
    let (body, status) = final_body(&outputs, handle).expect("the improved body");
    assert!(body.starts_with("aaabbb"));
    assert!(matches!(
        status,
        CompletionStatus::Partial {
            present: 0b011,
            finalized: true,
            ..
        }
    ));
    assert_eq!(finished(&outputs), vec![(handle, MissingOutcome::Improved)]);
}

#[test]
fn a_fetch_waits_rather_than_evict_another_reassembly() {
    let mut engine = engine();
    for id in 10..14 {
        engine
            .receive(&direct_envelope(), None, &fragment_msg(id, 0, 3, b"x"), 0)
            .unwrap();
    }
    drain(&mut engine);
    let partial = member_partial("aaa", 60_000);
    assert_eq!(
        engine.request_missing(&partial, None, 1_000),
        Err(MissingRefused::Busy)
    );
    assert!(!drain(&mut engine).iter().any(|output| matches!(
        output,
        Drained::Diagnostic(Diagnostic::ReassemblyEvicted { .. })
    )));
}

fn unavailable(fragment: Option<Fragment>) -> TextMessage<'static> {
    let mut unavailable = TextMessage::basic("");
    unavailable.message_type = MessageType::MessageUnavailable;
    unavailable.sequence = Some(MessageSequence {
        message_id: 5,
        fragment,
    });
    unavailable
}

#[test]
fn an_unavailable_part_leaves_a_fetch_to_the_rest() {
    let mut engine = engine();
    let partial = member_partial("aaa", 60_000);
    let handle = engine.request_missing(&partial, None, 0).unwrap();
    tick_through(&mut engine, 0, 6_000);
    member_fragment(&mut engine, Some(MEMBER_KEY), 0, 7_000);
    let part = unavailable(Some(Fragment { index: 1, count: 3 }));
    feed(&mut engine, &group_envelope(), None, &part, 7_500);
    assert_eq!(finished(&drain(&mut engine)), vec![]);
    member_fragment(&mut engine, Some(MEMBER_KEY), 2, 8_000);
    let outputs = tick_through(&mut engine, 8_000, 200_000);
    let (body, status) = final_body(&outputs, handle).expect("shown again");
    assert_eq!(body, "aaa…ccc");
    assert_eq!(gaps(&status), [(3, true)]);
    assert_eq!(finished(&outputs), vec![(handle, MissingOutcome::Improved)]);
}

#[test]
fn a_fetch_ends_when_every_missing_part_is_unavailable() {
    let mut engine = engine();
    let partial = member_partial("aaa", 60_000);
    let handle = engine.request_missing(&partial, None, 0).unwrap();
    tick_through(&mut engine, 0, 6_000);
    member_fragment(&mut engine, Some(MEMBER_KEY), 0, 7_000);
    for index in [1, 2] {
        assert_eq!(finished(&drain(&mut engine)), vec![]);
        let part = unavailable(Some(Fragment { index, count: 3 }));
        feed(&mut engine, &group_envelope(), None, &part, 7_500);
    }
    let outputs = drain(&mut engine);
    assert_eq!(final_body(&outputs, handle), None);
    assert_eq!(
        finished(&outputs),
        vec![(handle, MissingOutcome::Unavailable)]
    );
}

#[test]
fn a_fetch_ends_when_a_part_it_must_show_again_is_unavailable() {
    let mut engine = engine();
    let partial = member_partial("aaa", 60_000);
    let handle = engine.request_missing(&partial, None, 0).unwrap();
    tick_through(&mut engine, 0, 2_000);
    let part = unavailable(Some(Fragment { index: 0, count: 3 }));
    feed(&mut engine, &group_envelope(), None, &part, 3_000);
    assert_eq!(
        finished(&drain(&mut engine)),
        vec![(handle, MissingOutcome::Unavailable)]
    );
    // Nothing more is asked for.
    assert_eq!(asked(&tick_through(&mut engine, 4_000, 60_000)), []);
}

#[test]
fn an_unavailable_message_ends_a_fetch_as_it_is() {
    let mut engine = engine();
    let partial = member_partial("aaa", 60_000);
    let handle = engine.request_missing(&partial, None, 0).unwrap();
    tick_through(&mut engine, 0, 6_000);
    member_fragment(&mut engine, Some(MEMBER_KEY), 0, 7_000);
    feed(
        &mut engine,
        &group_envelope(),
        None,
        &unavailable(None),
        7_500,
    );
    let outputs = drain(&mut engine);
    assert_eq!(final_body(&outputs, handle), None);
    assert_eq!(
        finished(&outputs),
        vec![(handle, MissingOutcome::Unavailable)]
    );
}

#[test]
fn what_cannot_be_asked_for_is_refused() {
    let engine = engine();
    let offer = |partial: PartialMessage<'_>| engine.missing_offer(&partial, None, 0);
    assert_eq!(
        offer(PartialMessage {
            present: 0b111,
            ..member_partial("aaabbbccc", 0)
        }),
        MissingOffer::Refused(MissingRefused::Complete)
    );
    assert_eq!(
        offer(PartialMessage {
            sender_key: None,
            ..member_partial("aaa", 0)
        }),
        MissingOffer::Refused(MissingRefused::Unaddressable)
    );
    assert_eq!(
        offer(member_partial("aaa", 15 * 60_000)),
        MissingOffer::Refused(MissingRefused::TooOld)
    );
    assert_eq!(
        offer(PartialMessage {
            newest_id: Some(21),
            ..member_partial("aaa", 0)
        }),
        MissingOffer::Refused(MissingRefused::TooOld)
    );
    assert_eq!(
        offer(PartialMessage {
            newest_id: Some(20),
            ..member_partial("aaa", 0)
        }),
        MissingOffer::Ask
    );
}

#[test]
fn a_group_fetches_one_message_at_a_time() {
    let mut engine = engine();
    engine
        .request_missing(&member_partial("aaa", 0), None, 0)
        .unwrap();
    let other = PartialMessage {
        message_id: 4,
        ..member_partial("aaa", 0)
    };
    assert_eq!(
        engine.request_missing(&other, None, 0),
        Err(MissingRefused::Busy)
    );
}

#[test]
fn an_unaddressable_part_is_given_up_on_once() {
    let mut engine = engine();
    speak(&mut engine, 0);
    member_fragment(&mut engine, None, 0, 1_000);
    drain(&mut engine);
    let outputs = tick_through(&mut engine, 1_000, 100_000);
    let unaddressable = outputs
        .iter()
        .filter(|output| {
            matches!(
                output,
                Drained::Event(Event::RepairFinished {
                    outcome: RepairOutcome::Unaddressable,
                    ..
                })
            )
        })
        .count();
    assert_eq!(unaddressable, 1);
}

#[test]
fn asking_again_after_a_fetch_that_came_to_nothing_takes_its_answers() {
    let mut engine = engine();
    let partial = member_partial("aaa", 60_000);
    let first = engine.request_missing(&partial, None, 0).unwrap();
    let outputs = tick_through(&mut engine, 0, 200_000);
    assert_eq!(
        finished(&outputs),
        vec![(first, MissingOutcome::NoImprovement)]
    );

    let handle = engine.request_missing(&partial, None, 200_000).unwrap();
    assert_eq!(
        asked(&tick_through(&mut engine, 200_000, 206_000)),
        vec![0, 1, 2]
    );
    for index in 0..3 {
        member_fragment(&mut engine, Some(MEMBER_KEY), index, 207_000);
    }
    let outputs = drain(&mut engine);
    assert_eq!(
        final_body(&outputs, handle),
        Some(("aaabbbccc".into(), CompletionStatus::Complete))
    );
}

#[test]
fn a_message_that_came_back_different_is_not_asked_for_again() {
    let mut engine = engine();
    let partial = member_partial("zzz", 60_000);
    engine.request_missing(&partial, None, 0).unwrap();
    tick_through(&mut engine, 0, 6_000);
    for index in 0..3 {
        member_fragment(&mut engine, Some(MEMBER_KEY), index, 7_000);
    }
    drain(&mut engine);
    assert_eq!(
        engine.missing_offer(&partial, None, 8_000),
        MissingOffer::Refused(MissingRefused::Settled)
    );
}

#[test]
fn an_open_group_part_is_asked_of_the_key_the_platform_knows() {
    let mut engine = engine();
    member_fragment(&mut engine, None, 0, 0);
    let handle = shown_handle(&drain(&mut engine));
    let partial = member_partial("aaa", 0);
    assert_eq!(
        engine.request_missing(&partial, Some(handle), 0),
        Ok(handle)
    );
    let outputs = tick_through(&mut engine, 0, 6_000);
    assert_eq!(asked(&outputs), vec![1, 2]);
    assert!(outputs.iter().all(|output| !matches!(
        output,
        Drained::Transmit { destination, .. }
            if *destination != Destination::GroupPeer { group: GROUP, peer: MEMBER_KEY }
    )));
}

#[test]
fn a_group_asks_for_one_message_at_a_time_however_it_is_held() {
    let mut engine = engine();
    member_fragment(&mut engine, Some(MEMBER_KEY), 0, 0);
    let handle = shown_handle(&drain(&mut engine));
    engine
        .request_missing(&member_partial("aaa", 0), Some(handle), 0)
        .unwrap();
    let other = PartialMessage {
        message_id: 4,
        ..member_partial("aaa", 0)
    };
    assert_eq!(
        engine.request_missing(&other, None, 0),
        Err(MissingRefused::Busy)
    );
}

#[test]
fn an_edit_ends_a_fetch_of_what_it_replaces() {
    let mut engine = engine();
    let partial = member_partial("aaa", 60_000);
    let handle = engine.request_missing(&partial, None, 0).unwrap();
    tick_through(&mut engine, 0, 6_000);
    let mut edit = sequenced(6, "edited");
    edit.editing = Some(5);
    feed(&mut engine, &group_envelope(), None, &edit, 7_000);
    member_fragment(&mut engine, Some(MEMBER_KEY), 0, 7_500);
    member_fragment(&mut engine, Some(MEMBER_KEY), 1, 7_500);
    let mut outputs = drain(&mut engine);
    outputs.extend(tick_through(&mut engine, 8_000, 200_000));
    assert_eq!(final_body(&outputs, handle), None);
    assert_eq!(
        finished(&outputs),
        vec![(handle, MissingOutcome::NoImprovement)]
    );
}

/// What an edit, or a delete when `body` is empty, of message 5 leaves to
/// come when only its first fragment is here.
fn revised_while_reassembling(body: &str, in_fragments: bool) {
    let mut engine = engine();
    feed_fragment(&mut engine, 5, 0, 2, b"one ", 0);
    let handle = shown_handle(&drain(&mut engine));
    let mut edit = sequenced(6, body);
    edit.editing = Some(5);
    if in_fragments {
        let mut buffer = [0u8; 512];
        edit.sequence = Some(MessageSequence {
            message_id: 6,
            fragment: Some(Fragment { index: 0, count: 2 }),
        });
        let len = codec::encode(&edit, &mut buffer).unwrap();
        engine
            .receive(&direct_envelope(), None, &buffer[..len], 1_000)
            .unwrap();
        feed_fragment(&mut engine, 6, 1, 2, body.as_bytes(), 1_000);
    } else {
        feed(&mut engine, &direct_envelope(), None, &edit, 1_000);
    }
    let outputs = drain(&mut engine);
    assert!(outputs.iter().any(|output| match output {
        Drained::Edit { original, .. } | Drained::Delete { original, .. } =>
            *original == ResolvedRef::Handle(handle),
        _ => false,
    }));
    feed_fragment(&mut engine, 5, 1, 2, b"two", 2_000);
    let mut outputs = drain(&mut engine);
    outputs.extend(tick_through(&mut engine, 4_000, 200_000));
    assert_eq!(final_body(&outputs, handle), None);
    assert_eq!(asked(&outputs), []);
}

#[test]
fn an_edit_ends_the_reassembly_of_what_it_replaces() {
    revised_while_reassembling("edited", false);
    revised_while_reassembling("edited", true);
}

#[test]
fn a_delete_ends_the_reassembly_of_what_it_removes() {
    revised_while_reassembling("", false);
}

#[test]
fn a_fragmented_edit_that_names_itself_is_survived() {
    let mut engine = engine();
    let mut edit = sequenced(5, "one ");
    edit.editing = Some(5);
    edit.sequence = Some(MessageSequence {
        message_id: 5,
        fragment: Some(Fragment { index: 0, count: 2 }),
    });
    let mut buffer = [0u8; 512];
    let len = codec::encode(&edit, &mut buffer).unwrap();
    engine
        .receive(&direct_envelope(), None, &buffer[..len], 0)
        .unwrap();
    feed_fragment(&mut engine, 5, 1, 2, b"two", 0);
    assert!(!tick_through(&mut engine, 0, 2_000).is_empty());
}

/// Each body already shown is ended, though the arena cannot hold them all
/// at once: not being UTF-8, they take three octets for every one that came.
#[test]
fn a_sequence_reset_ends_what_was_still_arriving() {
    let mut engine = engine();
    let mut shown = Vec::new();
    for id in 0..3 {
        for index in 0..4 {
            feed_fragment(&mut engine, id, index, 10, &[0xFF; 160], 0);
            shown.extend(drain(&mut engine).iter().filter_map(|output| match output {
                Drained::Insert { handle, .. } => Some(*handle),
                _ => None,
            }));
        }
    }
    assert_eq!(shown.len(), 3);
    let mut reset = sequenced(9, "back");
    reset.sequence_reset = true;
    feed(&mut engine, &direct_envelope(), None, &reset, 1_000);
    let mut outputs = drain(&mut engine);
    engine.tick(1_100);
    outputs.extend(drain(&mut engine));
    for handle in shown {
        let (_, status) = final_body(&outputs, handle).expect("a final body");
        assert!(matches!(
            status,
            CompletionStatus::Partial {
                finalized: true,
                ..
            }
        ));
    }
}

/// The final body of a reassembly a Sequence Reset ended may come after
/// the new numbering has a gap of the same ID.
#[test]
fn what_a_sequence_reset_ended_leaves_a_new_gap_of_its_id_alone() {
    let mut engine = engine();
    for id in 0..3 {
        for index in 0..4 {
            feed_fragment(&mut engine, id, index, 10, &[0xFF; 160], 0);
            drain(&mut engine);
        }
    }
    let mut reset = sequenced(250, "back");
    reset.sequence_reset = true;
    feed(&mut engine, &direct_envelope(), None, &reset, 1_000);
    feed(
        &mut engine,
        &direct_envelope(),
        None,
        &sequenced(1, "one"),
        1_000,
    );
    feed(
        &mut engine,
        &direct_envelope(),
        None,
        &sequenced(3, "three"),
        1_000,
    );
    let gap = drain(&mut engine)
        .iter()
        .find_map(|output| match output {
            Drained::Insert {
                handle,
                wire_id: Some(2),
                presence: Presence::GapPending,
                ..
            } => Some(*handle),
            _ => None,
        })
        .expect("a placeholder for the new message 2");
    let outputs = tick_through(&mut engine, 2_000, 200_000);
    assert_eq!(redrawn(&outputs, gap), Some(Presence::Unavailable));
}

/// Message IDs come around again: a fragment of a new message 10 is not
/// the message 10 shown long before it.
#[test]
fn an_id_come_around_again_leaves_the_message_it_named_alone() {
    let mut engine = engine();
    feed(
        &mut engine,
        &direct_envelope(),
        None,
        &sequenced(10, "keep me"),
        0,
    );
    let kept = drain(&mut engine)
        .iter()
        .find_map(|output| match output {
            Drained::Insert { handle, .. } => Some(*handle),
            _ => None,
        })
        .expect("shown");
    for id in [120, 220] {
        feed(
            &mut engine,
            &direct_envelope(),
            None,
            &sequenced(id, "later"),
            0,
        );
    }
    feed_fragment(&mut engine, 10, 1, 2, b"two", 1_000);
    let mut outputs = drain(&mut engine);
    outputs.extend(tick_through(&mut engine, 2_000, 200_000));
    assert_eq!(redrawn(&outputs, kept), None);
    assert_eq!(final_body(&outputs, kept), None);
}

/// Message 1, whose place was held, with only its second fragment here.
/// Returns the engine and the placeholder.
fn placeholder_with_a_later_fragment() -> (TestEngine, MessageHandle) {
    let mut engine = engine();
    feed(&mut engine, &direct_envelope(), None, &sequenced(0, "a"), 0);
    feed(&mut engine, &direct_envelope(), None, &sequenced(2, "c"), 0);
    let placeholder = drain(&mut engine)
        .iter()
        .find_map(|output| match output {
            Drained::Insert {
                handle,
                presence: Presence::GapPending,
                ..
            } => Some(*handle),
            _ => None,
        })
        .expect("a placeholder");
    feed_fragment(&mut engine, 1, 1, 2, b"two", 1_000);
    drain(&mut engine);
    (engine, placeholder)
}

#[test]
fn a_placeholder_ends_with_the_reassembly_that_took_it_over() {
    let (mut engine, placeholder) = placeholder_with_a_later_fragment();
    let outputs = tick_through(&mut engine, 2_000, 200_000);
    assert_eq!(redrawn(&outputs, placeholder), Some(Presence::Unavailable));
}

#[test]
fn an_edit_fills_a_placeholder_a_reassembly_took_over() {
    let (mut engine, placeholder) = placeholder_with_a_later_fragment();
    let mut edit = sequenced(3, "edited");
    edit.editing = Some(1);
    feed(&mut engine, &direct_envelope(), None, &edit, 2_000);
    let outputs = drain(&mut engine);
    assert!(outputs.iter().any(|output| matches!(output,
        Drained::Insert { handle, presence: Presence::Present, body, .. }
            if *handle == placeholder && body == "edited")));
    let later = tick_through(&mut engine, 4_000, 200_000);
    assert_eq!(final_body(&later, placeholder), None);
    assert_eq!(redrawn(&later, placeholder), None);
}

#[test]
fn an_unavailable_message_leaves_no_part_to_ask_for() {
    let mut engine = engine();
    feed_fragment(&mut engine, 5, 0, 3, b"aaa", 0);
    let handle = shown_handle(&drain(&mut engine));
    feed(
        &mut engine,
        &direct_envelope(),
        None,
        &unavailable(None),
        1_000,
    );
    let (body, status) = final_body(&drain(&mut engine), handle).expect("a final body");
    assert_eq!(body, "aaa…");
    assert_eq!(gaps(&status), [(3, true)]);
}

#[test]
fn a_reply_to_a_fetched_message_names_it() {
    let mut engine = engine();
    let partial = PartialMessage {
        conversation: direct_conv(),
        sender: SenderScope::Peer(PEER),
        sender_key: Some(PEER),
        ..member_partial("aaa", 60_000)
    };
    let handle = engine.request_missing(&partial, None, 0).unwrap();
    drain(&mut engine);
    assert_eq!(
        regarding_sent(&mut engine, handle),
        Some(umsh_text::Regarding::Unicast { message_id: 5 })
    );
}

// ---------------------------------------------------------------------
// Sender standing
// ---------------------------------------------------------------------

fn stranger(index: u8) -> PublicKey {
    PublicKey([0x80 | index; 32])
}

fn stranger_envelope(peer: PublicKey) -> Envelope {
    Envelope {
        path: DeliveryPath::Unicast,
        conversation: ConversationKey::Direct { peer },
        sender: SenderScope::Peer(peer),
    }
}

fn feed_as(
    engine: &mut TestEngine,
    envelope: &Envelope,
    payload: &[u8],
    standing: Standing,
    now_ms: u64,
) {
    engine
        .receive_with_standing(envelope, None, payload, standing, now_ms)
        .expect("receive should validate");
}

fn encoded(message: &TextMessage<'_>) -> Vec<u8> {
    let mut buffer = [0u8; 512];
    let len = codec::encode(message, &mut buffer).unwrap();
    buffer[..len].to_vec()
}

#[test]
fn an_unaccepted_gap_of_eight_sends_no_repair() {
    let mut engine = engine();
    let envelope = stranger_envelope(stranger(1));
    feed_as(
        &mut engine,
        &envelope,
        &encoded(&sequenced(0, "a")),
        Standing::Unaccepted,
        0,
    );
    drain(&mut engine);
    feed_as(
        &mut engine,
        &envelope,
        &encoded(&sequenced(9, "j")),
        Standing::Unaccepted,
        100,
    );
    let outputs = drain(&mut engine);
    // The gap is held for the user, as an idle group gap is.
    let held: Vec<MessageHandle> = outputs
        .iter()
        .filter_map(|output| match output {
            Drained::Insert {
                handle,
                presence: Presence::GapIdle,
                ..
            } => Some(*handle),
            _ => None,
        })
        .collect();
    assert_eq!(held.len(), 8);
    for now_ms in (1_000..120_000).step_by(1_000) {
        engine.tick(now_ms);
        assert_eq!(transmits(&drain(&mut engine)), 0, "at {now_ms} ms");
    }

    // The user can still ask for one, and its answer fills it.
    engine.request_repair(held[0], 120_000).unwrap();
    engine.tick(120_000);
    assert_eq!(transmits(&drain(&mut engine)), 1);
    feed_as(
        &mut engine,
        &envelope,
        &encoded(&sequenced(1, "b")),
        Standing::Unaccepted,
        123_000,
    );
    assert_eq!(
        redrawn(&drain(&mut engine), held[0]),
        Some(Presence::Present)
    );
}

#[test]
fn strangers_never_evict_an_accepted_stream_or_reassembly() {
    let mut engine = engine();
    let accepted = direct_envelope();
    feed_as(
        &mut engine,
        &accepted,
        &encoded(&sequenced(0, "hello")),
        Standing::Accepted,
        0,
    );
    feed_as(
        &mut engine,
        &accepted,
        &fragment_msg(1, 0, 2, b"ab"),
        Standing::Accepted,
        10,
    );
    drain(&mut engine);

    // Sixteen strangers, each opening a stream and a reassembly.
    for index in 0..16 {
        let envelope = stranger_envelope(stranger(index));
        let now_ms = 100 + u64::from(index);
        feed_as(
            &mut engine,
            &envelope,
            &encoded(&sequenced(0, "hi")),
            Standing::Unaccepted,
            now_ms,
        );
        feed_as(
            &mut engine,
            &envelope,
            &fragment_msg(1, 0, 2, b"xy"),
            Standing::Unaccepted,
            now_ms,
        );
    }
    drain(&mut engine);

    // The accepted stream still deduplicates...
    feed_as(
        &mut engine,
        &accepted,
        &encoded(&sequenced(0, "hello")),
        Standing::Accepted,
        200,
    );
    assert!(drain(&mut engine).iter().any(|output| matches!(
        output,
        Drained::Diagnostic(Diagnostic::DuplicateMessage { message_id: 0 })
    )));
    // ...and its reassembly completes.
    feed_as(
        &mut engine,
        &accepted,
        &fragment_msg(1, 1, 2, b"cd"),
        Standing::Accepted,
        210,
    );
    assert!(drain(&mut engine).iter().any(|output| matches!(
        output,
        Drained::UpdateBody {
            body,
            status: CompletionStatus::Complete,
            ..
        } if body == "abcd"
    )));
}

#[test]
fn losing_standing_holds_pending_repairs_for_the_user() {
    let mut engine = engine();
    feed(&mut engine, &direct_envelope(), None, &sequenced(0, "a"), 0);
    feed(
        &mut engine,
        &direct_envelope(),
        None,
        &sequenced(3, "d"),
        100,
    );
    drain(&mut engine);
    assert!(engine.set_standing(|_| Standing::Unaccepted, 200));
    drain(&mut engine);
    for now_ms in (1_000..60_000).step_by(1_000) {
        engine.tick(now_ms);
        assert_eq!(transmits(&drain(&mut engine)), 0, "at {now_ms} ms");
    }
}
