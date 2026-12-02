//! Received frames to engine sources, with the group display rules.

use alloc::vec::Vec;

use umsh_core::{GroupKey, NodeHint, PayloadType, PublicKey, RepeaterHint};
use umsh_node::{PacketFamily, ReceivedPacketRef};

use crate::chat::{GroupRegistry, TextSource};
use crate::{GroupFrame, Refusal, WellKnownGroups};

/// Radio observations for a received frame.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RxSummary {
    pub rssi_dbm: Option<i16>,
    pub snr_centibels: Option<i16>,
    pub lqi: Option<u8>,
    /// Radio links the frame crossed to get here, counting the final one
    /// into this device. Absent for a frame source-routed without a
    /// complete trace, whose hops nobody recorded.
    pub hop_count: Option<u8>,
    /// Intermediate-repeater hints in trace order: nearest us first, which is
    /// usable directly as a source route back. Empty when the trace was
    /// truncated in transit.
    pub route_hints: Vec<RepeaterHint>,
    pub source_authenticated: bool,
    /// The sender is authenticated as the key the frame names: its frame
    /// signature verified, or a unicast's MIC named it. A group's MIC
    /// alone never counts.
    pub sender_authenticated: bool,
    /// It came under a session with forward secrecy.
    pub forward_secret: bool,
    /// The frame requested an acknowledgment, so the device node judged
    /// its sender before taking it.
    pub ack_requested: bool,
    /// Seconds the frame spent queued on the radio before delivery; zero
    /// for a live reception.
    pub buffered_age_s: u32,
}

impl RxSummary {
    pub fn from_packet(packet: &ReceivedPacketRef<'_>) -> Self {
        Self {
            rssi_dbm: packet.rssi(),
            snr_centibels: packet.snr().map(|snr| snr.as_centibels()),
            lqi: packet.lqi().map(|lqi| lqi.get()),
            hop_count: packet.hop_count(),
            route_hints: packet
                .trace()
                .and_then(|trace| trace.complete_hints())
                .into_iter()
                .flatten()
                .collect(),
            source_authenticated: packet.source_authenticated(),
            sender_authenticated: packet.sender_authenticated(),
            forward_secret: packet.forward_secret(),
            ack_requested: packet.header().ack_requested(),
            buffered_age_s: packet.rx().buffered_age_s(),
        }
    }
}

/// A text frame copied out of a receive callback.
///
/// The callback runs inside the node's pump, where the chat facade is not
/// at hand, so the group is held by the key that authenticated the frame
/// until [`InboundText::source`] resolves it against the facade's groups.
#[derive(Clone)]
pub struct InboundText {
    origin: Origin,
    /// The text payload, without the payload-type byte.
    pub payload: Vec<u8>,
    pub received_at_ms: Option<u64>,
    pub rx: RxSummary,
}

#[derive(Clone, Copy)]
enum Origin {
    Direct {
        peer: PublicKey,
    },
    GroupChat {
        group: GroupKey,
        hint: NodeHint,
        full_key: Option<PublicKey>,
    },
    GroupDirect {
        group: GroupKey,
        peer: PublicKey,
    },
}

impl InboundText {
    /// The key of the group it came on, for a group frame: one the node
    /// holds, since the key authenticated the frame.
    pub fn group_key(&self) -> Option<GroupKey> {
        match self.origin {
            Origin::Direct { .. } => None,
            Origin::GroupChat { group, .. } | Origin::GroupDirect { group, .. } => Some(group),
        }
    }

    /// Who sent it, with its group named by short group ID. `None` when
    /// `groups` does not hold the group—one the session has left.
    pub fn source(&self, groups: &GroupRegistry) -> Option<TextSource> {
        Some(match self.origin {
            Origin::Direct { peer } => TextSource::Direct { peer },
            Origin::GroupChat {
                group,
                hint,
                full_key,
            } => TextSource::GroupChat {
                group: groups.short_group_id_for(&group)?,
                hint,
                full_key,
            },
            Origin::GroupDirect { group, peer } => TextSource::GroupDirect {
                group: groups.short_group_id_for(&group)?,
                peer,
            },
        })
    }
}

/// What a received frame is to a chat session.
#[derive(Clone)]
pub enum Inbound {
    /// A text message to feed the facade.
    Text(InboundText),
    /// Our own multicast, relayed back to us. It is the message we already
    /// have, not a second one, but it is evidence: something received our
    /// frame and forwarded it, the only reachability signal a multicast ever
    /// produces.
    Echo { hop_count: Option<u8> },
    /// A text frame the group rules say must not be shown.
    Refused(Refusal),
}

/// Classify a received frame for a chat session whose identity is
/// `local_key`.
///
/// `None` for anything that is not a text frame a chat session holds: another
/// payload type, a unicast or group unicast without its sender's key, a
/// multicast without a claimed hint, or another packet family.
///
/// The checks on the well-known groups live here, at the chat layer, rather
/// than under the MAC: the requirements are about chat messages, and the MAC
/// is deliberately incurious about what it carries. A frame that fails one is
/// refused rather than shown unmarked—a message the reader would act on in an
/// emergency must not arrive with its origin or its reach in question.
/// [`WellKnownGroups::refusal`] decides, so the detached device's receipt
/// cue holds frames to the same rules.
pub fn inbound_text(
    packet: &ReceivedPacketRef<'_>,
    local_key: &PublicKey,
    well_known: &WellKnownGroups,
) -> Option<Inbound> {
    if packet.payload_type() != PayloadType::TextMessage {
        return None;
    }
    let family = packet.packet_family();
    // Every group send carries our full source address, so a repeater's copy
    // arrives naming us. Scoped to multicast, because a directed frame naming
    // us is not an echo: a unicast reaches a receive handler only when it also
    // named a local identity as its destination, which makes it a message we
    // addressed to ourselves. That belongs in the transcript like any other.
    if family == PacketFamily::Multicast && packet.from_key() == Some(*local_key) {
        return Some(Inbound::Echo {
            hop_count: packet.hop_count(),
        });
    }
    let group = packet.group().map(|group| *group.key());
    if let Some(key) = &group {
        let frame = GroupFrame {
            packet_type: packet.packet_type(),
            encrypted: packet.encrypted(),
            full_source: packet.has_full_source() && packet.from_key().is_some(),
            signed: packet.sender_authenticated(),
            payload: packet.payload_bytes(),
        };
        if let Some(refusal) = well_known.refusal(key, &frame) {
            return Some(Inbound::Refused(refusal));
        }
    }
    let origin = match (family, group) {
        (PacketFamily::Unicast, _) => Origin::Direct {
            peer: packet.from_key()?,
        },
        // Membership is what the group MIC authenticates; the hint is the
        // only sender identity a multicast frame must carry.
        (PacketFamily::Multicast, Some(group)) => Origin::GroupChat {
            group,
            hint: packet.from_hint()?,
            full_key: packet.from_key(),
        },
        // Without a full key there is nobody to attribute the message to, and
        // nobody to answer a repair request to.
        (PacketFamily::GroupUnicast, Some(group)) => Origin::GroupDirect {
            group,
            peer: packet.from_key()?,
        },
        _ => return None,
    };
    Some(Inbound::Text(InboundText {
        origin,
        payload: packet.payload().to_vec(),
        received_at_ms: packet.received_at_ms(),
        rx: RxSummary::from_packet(packet),
    }))
}
