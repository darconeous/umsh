//! Which frames leave the channel to an acknowledgment, and which are one
//! (UEP-0012 § Acknowledgment Quiet Period). Both are read from the frame
//! alone, so every user of a radio judges what was on its air alike.

use crate::{
    ESTABLISHED_ROUTE_EXTRA_FLOOD_HOPS, OptionNumber, PacketHeader, PacketType, ParsedOptions,
    iter_options,
};

/// The most flood hops a packet may have, spent and left together, for the
/// nodes that send and hear it to stay quiet for its acknowledgment. A send
/// to a direct neighbor, or along a source route, has no more than this.
const MAX_FLOOD_HOPS: u8 = 1;

const _: () = assert!(ESTABLISHED_ROUTE_EXTRA_FLOOD_HOPS <= MAX_FLOOD_HOPS);

/// Whether `frame` starts an acknowledgment quiet period when it leaves the
/// air, and if so the `ack_mic` its acknowledgment will carry.
///
/// It does if it draws an immediate acknowledgment and is no general flood.
/// The flood hops it has spent and has left add up to the same for every
/// copy, so every node that hears one judges alike. A frame that is not a
/// UMSH packet never does.
pub fn ack_quiet_mic(frame: &[u8]) -> Option<[u8; 4]> {
    let header = PacketHeader::parse(frame).ok()?;
    let general_flood = header
        .flood_hops
        .is_some_and(|hops| hops.remaining() + hops.accumulated() > MAX_FLOOD_HOPS);
    if !header.ack_requested() || general_flood || !source_route_consumed(frame, &header) {
        return None;
    }
    frame.get(header.mic_range)?.first_chunk().copied()
}

/// The `ack_mic` of the packet `frame` acknowledges: it is a MAC ack, or
/// carries an [Ack MIC option](ack_mic_option).
pub fn acknowledged_mic(frame: &[u8]) -> Option<[u8; 4]> {
    let header = PacketHeader::parse(frame).ok()?;
    if header.packet_type() == PacketType::MacAck {
        frame.get(header.mic_range)?.first_chunk().copied()
    } else {
        ack_mic_option(frame, &header)
    }
}

/// The value of a frame's [Ack MIC option], when it carries a well-formed
/// one.
///
/// [Ack MIC option]: https://darconeous.github.io/umsh/docs/protocol/packet-options.html#ack-mic-option-8
pub fn ack_mic_option(frame: &[u8], header: &PacketHeader) -> Option<[u8; 4]> {
    if header.options_range.is_empty() {
        return None;
    }
    iter_options(frame, header.options_range.clone())
        .filter_map(Result::ok)
        .find_map(|(number, value)| {
            (OptionNumber::from(number) == OptionNumber::AckMic)
                .then(|| <[u8; 4]>::try_from(value).ok())
                .flatten()
        })
}

/// Whether `frame` has no source-route hops pending, so that its destination
/// acknowledges it if it asks for that.
///
/// An empty SourceRoute still matters for provenance, but it no longer
/// constrains forwarding and therefore counts as "at the destination" for
/// ACK purposes.
pub fn source_route_consumed(frame: &[u8], header: &PacketHeader) -> bool {
    ParsedOptions::extract(frame, header.options_range.clone())
        .is_ok_and(|options| options.source_route.is_none_or(|range| range.is_empty()))
}
