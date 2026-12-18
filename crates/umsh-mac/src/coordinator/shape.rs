//! Send shapes: everything a frame carries besides its payload.
//!
//! Besides what [`SendOptions`] asks for, a send carries fields that come
//! from MAC state: the operator callsign, and for unicast and group unicast
//! the cached route, the flood budget narrowed against it, and a trace for
//! route discovery. A [`SendShape`] holds all of it, resolved once, so that
//! building a frame and asking how much payload one can take see the same
//! frame.
//!
//! Each send kind resolves a short chain of complete shapes in order of
//! preference. The MAC sends the first one the payload fits, and
//! [`Mac::payload_capacity`] reports the most any of them can take.

use super::*;
use umsh_core::{MicSize, RegionList};

/// Where a send goes, as far as building its frame is concerned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendDestination<'a> {
    /// A broadcast.
    Broadcast,
    /// A multicast on a configured group, named by its key.
    Multicast(&'a GroupKey),
    /// A unicast to a registered peer.
    Unicast(&'a PublicKey),
    /// A group unicast to a registered peer over a configured group.
    GroupUnicast {
        /// The destination.
        peer: &'a PublicKey,
        /// The configured group it is sealed under, named by its key.
        group: &'a GroupKey,
    },
}

impl SendDestination<'_> {
    /// `group_hint` is the hint the destination's group key derives, for
    /// the kinds that have one. Only its width matters to a measurement.
    pub(super) fn target(&self, group_hint: Option<GroupHint>) -> SendTarget {
        let group_hint = || group_hint.unwrap_or(GroupHint([0; 2]));
        match *self {
            Self::Broadcast => SendTarget::Broadcast,
            Self::Multicast(_) => SendTarget::Multicast(group_hint()),
            Self::Unicast(peer) => SendTarget::Unicast(peer.hint()),
            Self::GroupUnicast { peer, .. } => SendTarget::GroupUnicast {
                group: group_hint(),
                dst: peer.hint(),
            },
        }
    }

    pub(super) fn group(&self) -> Option<&GroupKey> {
        match *self {
            Self::Multicast(group) | Self::GroupUnicast { group, .. } => Some(group),
            Self::Broadcast | Self::Unicast(_) => None,
        }
    }

    fn peer(&self) -> Option<&PublicKey> {
        match *self {
            Self::Unicast(peer) | Self::GroupUnicast { peer, .. } => Some(peer),
            Self::Broadcast | Self::Multicast(_) => None,
        }
    }
}

/// The addressing a frame is built with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SendTarget {
    Broadcast,
    Multicast(GroupHint),
    Unicast(NodeHint),
    GroupUnicast { group: GroupHint, dst: NodeHint },
}

/// Every field and option a frame carries, apart from the payload and the
/// values fixed only when it is sent: the frame counter, the salt, and the
/// MIC.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct SendShape {
    pub full_source: bool,
    pub ack_requested: bool,
    pub encrypted: bool,
    pub mic_size: MicSize,
    pub salted: bool,
    pub flood_hops: Option<u8>,
    /// Never empty: a route that constrains no hop is not attached.
    pub source_route: Option<Vec<RepeaterHint, MAX_SOURCE_ROUTE_HINTS>>,
    pub operator_callsign: Option<HamAddr>,
    pub trace: bool,
    pub ack_mic: Option<[u8; 4]>,
    pub regions: RegionList,
    /// The MAC would Route-Retry this frame if its ack timed out, so its
    /// retry form has to fit too.
    pub route_retry: bool,
    /// A Frame Signature option on a broadcast, `D` on anything else.
    pub signed: bool,
    /// The send follows the peer's provisional route
    /// ([`Mac::provisional_send_route`]).
    pub provisional: bool,
}

/// A broadcast or multicast between choosing its shape and being queued.
/// Signing awaits the identity in between, and the frame is rebuilt from
/// this afterward rather than held across the wait.
pub(super) struct PreparedSend {
    pub shape: SendShape,
    pub receipt: SendReceipt,
    pub frame_counter: u32,
    pub salt: Option<u16>,
    pub not_before_ms: u64,
    pub power_dbm: Option<i8>,
}

/// A send's shapes, most preferred first.
pub(super) type ShapeChain = Vec<SendShape, 4>;

/// A frame built from a [`SendShape`]. A broadcast is finished once built;
/// every other kind still has to be sealed.
pub(super) enum ShapedFrame<'b> {
    Plain(&'b [u8]),
    Secured(UnsealedPacket<'b>),
}

impl ShapedFrame<'_> {
    pub fn len(&self) -> usize {
        match self {
            Self::Plain(frame) => frame.len(),
            Self::Secured(packet) => packet.total_len(),
        }
    }
}

/// Apply the shape's options, which every builder type spells the same way
/// but no trait unites. They go in ascending number order: Source Route (3),
/// Operator Callsign (4), Trace (7), Ack MIC (8), Region (11). A
/// broadcast's Frame Signature (0) goes ahead of them all, added by
/// [`build_shaped`].
macro_rules! apply_shape {
    ($builder:expr, $shape:expr, $options:expr) => {{
        let shape: &SendShape = $shape;
        let mut builder = $builder;
        if let Some(hops) = shape.flood_hops {
            builder = builder.flood_hops(hops);
        }
        for &(number, value) in &$options {
            if let Some(value) = value {
                builder = builder.option(number, value);
            }
        }
        builder
    }};
}

/// Build `payload` into `buf` in `shape`, from `source`.
pub(super) fn build_shaped<'b>(
    target: SendTarget,
    source: &PublicKey,
    shape: &SendShape,
    frame_counter: u32,
    salt: Option<u16>,
    payload: &[u8],
    buf: &'b mut [u8],
) -> Result<ShapedFrame<'b>, BuildError> {
    let mut route_bytes = [[0; 2]; MAX_SOURCE_ROUTE_HINTS];
    let route = if let Some(route) = &shape.source_route {
        for (out, hint) in route_bytes.iter_mut().zip(route) {
            *out = hint.0;
        }
        Some(route_bytes[..route.len()].as_flattened())
    } else {
        None
    };
    let options = [
        (OptionNumber::SourceRoute, route),
        (
            OptionNumber::OperatorCallsign,
            shape
                .operator_callsign
                .as_ref()
                .map(|call| call.as_trimmed_slice()),
        ),
        (OptionNumber::Trace, shape.trace.then_some(&[][..])),
        (
            OptionNumber::AckMic,
            shape.ack_mic.as_ref().map(|mic| mic.as_slice()),
        ),
        (
            OptionNumber::Region,
            (!shape.regions.is_empty()).then(|| shape.regions.as_bytes()),
        ),
    ];
    macro_rules! with_source {
        ($builder:expr) => {
            if shape.full_source {
                $builder.source_full(source)
            } else {
                $builder.source_hint(source.hint())
            }
        };
    }
    macro_rules! secured {
        ($builder:expr) => {{
            let mut builder = $builder.mic_size(shape.mic_size);
            if let Some(salt) = salt {
                builder = builder.salt(salt);
            }
            if shape.signed {
                builder = builder.signed();
            }
            apply_shape!(builder, shape, options)
                .payload(payload)
                .build()
        }};
    }
    let builder = PacketBuilder::new(buf);
    Ok(match target {
        SendTarget::Broadcast => {
            let mut builder = with_source!(builder.broadcast());
            if shape.signed {
                builder = builder.signed(frame_counter);
            }
            ShapedFrame::Plain(
                apply_shape!(builder, shape, options)
                    .payload(payload)
                    .build()?,
            )
        }
        SendTarget::Multicast(group) => {
            let mut builder = with_source!(builder.multicast(group)).frame_counter(frame_counter);
            if shape.encrypted {
                builder = builder.encrypted();
            }
            ShapedFrame::Secured(secured!(builder)?)
        }
        SendTarget::Unicast(dst) => {
            let mut builder = with_source!(builder.unicast(dst)).frame_counter(frame_counter);
            if shape.ack_requested {
                builder = builder.ack_requested();
            }
            if shape.encrypted {
                builder = builder.encrypted();
            }
            ShapedFrame::Secured(secured!(builder)?)
        }
        SendTarget::GroupUnicast { group, dst } => {
            let mut builder =
                with_source!(builder.group_unicast(group, dst)).frame_counter(frame_counter);
            if shape.ack_requested {
                builder = builder.ack_requested();
            }
            if !shape.encrypted {
                builder = builder.unencrypted();
            }
            ShapedFrame::Secured(secured!(builder)?)
        }
    })
}

/// Whether a send earns its first Route Retry when its ack times out. Any
/// further one follows only a send that earned the first
/// ([`next_route_retry`]).
///
/// Shared by the timeout path, which knows every input, and send-time
/// planning, which asks whether a retry could ever happen and so takes the
/// runtime inputs as true. Only a send with an ack to wait for learns that
/// it failed, and only one with a flood budget of its own has a budget to
/// rediscover a route with. Past that, a send that assumed a route (an
/// attached source route, or a budget the MAC narrowed) always earns one,
/// and one that assumed nothing earns one only when the peer is worth a
/// second flood: it was heard recently, or the send is a reachability test
/// (see [`Mac::can_attempt_route_retry`]).
pub(super) fn route_retry_eligible(
    expects_ack: bool,
    requested_flood_hops: Option<u8>,
    route_assumed: bool,
    peer_worth_a_second_flood: bool,
) -> bool {
    expects_ack
        && requested_flood_hops.is_some_and(|hops| hops > 0)
        && (route_assumed || peer_worth_a_second_flood)
}

impl<
    P: Platform,
    const IDENTITIES: usize,
    const PEERS: usize,
    const GROUPS: usize,
    const ACKS: usize,
    const TX: usize,
    const FRAME: usize,
    const DUP: usize,
    const HOLDS: usize,
    const RX_STRANGERS: usize,
    const RETIRED: usize,
> Mac<P, IDENTITIES, PEERS, GROUPS, ACKS, TX, FRAME, DUP, HOLDS, RX_STRANGERS, RETIRED>
{
    /// The most payload a send from `from` to `destination` with `options`
    /// can carry.
    ///
    /// A payload within it builds in some shape the MAC is allowed to send,
    /// and if that shape could be Route-Retried, its retry form fits too.
    /// A frame that carries a Trace is held one byte below the frame limit,
    /// so the first repeater always has room for at least a truncated trace.
    ///
    /// A peer that is not registered is measured as a first contact: no
    /// route known, flooding as asked. A group that is not configured
    /// measures as one that is. Sending to either still needs it
    /// registered.
    pub fn payload_capacity(
        &self,
        from: LocalIdentityId,
        destination: SendDestination<'_>,
        options: &SendOptions,
    ) -> Result<usize, SendError> {
        let source = *self
            .identity(from)
            .ok_or(SendError::IdentityMissing)?
            .identity()
            .public_key();
        let options = Self::sanitized_send_options(destination, options);
        let chain = self.resolve_shapes(destination, &options, true)?;
        let mut capacity = 0;
        for shape in &chain {
            let Ok((len, retry_len)) =
                self.measure_shape(destination, &source, shape, &[0], options.flood_hops)
            else {
                continue;
            };
            let mut shape_capacity = self.shape_limit(shape).saturating_sub(len - 1);
            if let Some(retry_len) = retry_len {
                let retry_capacity = (self.max_frame() - 1).saturating_sub(retry_len - 1);
                shape_capacity = shape_capacity.min(retry_capacity);
            }
            capacity = capacity.max(shape_capacity);
        }
        Ok(capacity)
    }

    /// The largest frame the radio sends.
    pub(super) fn max_frame(&self) -> usize {
        self.radio.max_frame_size().min(FRAME)
    }

    /// The frame limit a shape is held to: one byte below the radio's for a
    /// traced frame, so a repeater can still add its entry (at worst a
    /// lone `0xFF`).
    pub(super) fn shape_limit(&self, shape: &SendShape) -> usize {
        if shape.trace {
            self.max_frame() - 1
        } else {
            self.max_frame()
        }
    }

    /// The options a send of this kind actually honors. Broadcasts are
    /// unencrypted, unacknowledged and unsalted; multicast is never
    /// acknowledged; only unicast and group unicast carry an Ack MIC.
    pub(super) fn sanitized_send_options(
        destination: SendDestination<'_>,
        options: &SendOptions,
    ) -> SendOptions {
        let mut options = options.clone();
        match destination {
            SendDestination::Broadcast => {
                options.encrypted = false;
                options.ack_requested = false;
                options.salt = false;
                options.ack_mic = None;
            }
            SendDestination::Multicast(_) => {
                options.ack_requested = false;
                options.ack_mic = None;
            }
            SendDestination::Unicast(_) | SendDestination::GroupUnicast { .. } => {}
        }
        options
    }

    /// The chain of shapes a send may go out in, most preferred first:
    ///
    /// 1. everything the send asks for and the MAC adds;
    /// 2. the same without the Ack MIC;
    /// 3. then without the trace;
    /// 4. then, for unicast and group unicast, without the cached source
    ///    route, flooding with the budget that covers it instead. A route
    ///    is dropped only when that budget reaches the peer: under
    ///    `no_flood()`, or a budget too short for the route, the route is
    ///    the only way there and the chain ends at step 3.
    ///
    /// `options` must already be [sanitized](Self::sanitized_send_options).
    pub(super) fn resolve_send_shapes(
        &self,
        destination: SendDestination<'_>,
        options: &SendOptions,
    ) -> Result<ShapeChain, SendError> {
        self.resolve_shapes(destination, options, false)
    }

    /// [`resolve_send_shapes`](Self::resolve_send_shapes), taking a peer
    /// that is not registered for a first contact, and a group that is
    /// not configured for one that is, when `strangers` allows.
    fn resolve_shapes(
        &self,
        destination: SendDestination<'_>,
        options: &SendOptions,
        strangers: bool,
    ) -> Result<ShapeChain, SendError> {
        if !strangers
            && let Some(group) = destination.group()
            && self.groups.lookup_by_key(group).is_none()
        {
            return Err(SendError::GroupMissing);
        }
        let base = SendShape {
            full_source: options.full_source,
            ack_requested: options.ack_requested,
            encrypted: options.encrypted,
            mic_size: options.mic_size,
            salted: options.salt,
            flood_hops: options.flood_hops,
            source_route: options
                .source_route
                .clone()
                .filter(|route| !route.is_empty()),
            operator_callsign: self.operating_policy.operator_callsign,
            trace: false,
            ack_mic: options.ack_mic,
            regions: options.regions,
            route_retry: false,
            signed: options.signed,
            provisional: false,
        };
        let mut chain = ShapeChain::new();
        let mut push = |shape: SendShape| {
            // At most four distinct shapes are ever pushed.
            let _ = chain.push(shape);
        };

        let Some(peer) = destination.peer() else {
            let primary = SendShape {
                trace: options.trace
                    && Self::frame_is_repeatable(base.flood_hops, base.source_route.as_deref()),
                ..base
            };
            if primary.trace {
                push(primary.clone());
            }
            push(SendShape {
                trace: false,
                ..primary
            });
            return Ok(chain);
        };

        let peer_id = match self.peer_registry.lookup_by_key(peer) {
            Some((peer_id, _)) => Some(peer_id),
            None if strangers => None,
            None => return Err(SendError::PeerMissing),
        };
        let provisional = self.provisional_send_route(destination, peer_id, options);
        let (route, flood_hops) = match provisional {
            // The margin past the route's end, or as the only flood hops of
            // a direct route, within what the send allows.
            Some(route) => (
                match route {
                    CachedRoute::Source(hints) => Some(hints.clone()),
                    CachedRoute::Direct | CachedRoute::Flood { .. } => None,
                },
                options.flood_hops.map(|requested| {
                    requested
                        .min(
                            crate::ESTABLISHED_ROUTE_EXTRA_FLOOD_HOPS
                                .max(options.route_slack.unwrap_or(0)),
                        )
                        .min(MAX_FLOOD_HOPS)
                }),
            ),
            None => {
                let route = self.effective_source_route(peer_id, options);
                let flood_hops = self.effective_flood_hops(peer_id, options, route.as_ref());
                (route, flood_hops)
            }
        };
        // A caller asking for a trace is asking for a path to be recorded,
        // not for an empty option: a frame no repeater may carry has no path
        // to record, and the request is dropped rather than honored blind.
        // A provisional route is no route for discovery's purposes.
        let trace = Self::frame_is_repeatable(flood_hops, route.as_deref())
            && (options.trace
                || provisional.is_some()
                || self.needs_route_discovery(peer_id, route.as_ref()));
        // Planning asks whether a retry could ever happen, so the inputs only
        // known at timeout are taken as true.
        let route_retry =
            route_retry_eligible(options.ack_requested, options.flood_hops, true, true);
        let primary = SendShape {
            flood_hops,
            source_route: route.clone(),
            trace,
            route_retry,
            provisional: provisional.is_some(),
            ..base
        };
        if primary.ack_mic.is_some() {
            push(primary.clone());
        }
        let without_ack_mic = SendShape {
            ack_mic: None,
            ..primary
        };
        if without_ack_mic.trace || without_ack_mic.provisional {
            push(without_ack_mic.clone());
        }
        if without_ack_mic.provisional {
            // A provisional route is followed only with a trace; a frame too
            // large to carry one goes as if there were no such route.
            let route = self.effective_source_route(peer_id, options);
            let flood_hops = self.effective_flood_hops(peer_id, options, route.as_ref());
            let unrouted = SendShape {
                flood_hops,
                trace: Self::frame_is_repeatable(flood_hops, route.as_deref())
                    && (options.trace || self.needs_route_discovery(peer_id, route.as_ref())),
                source_route: route,
                provisional: false,
                ..without_ack_mic
            };
            if unrouted.trace {
                push(unrouted.clone());
            }
            push(SendShape {
                trace: false,
                ..unrouted
            });
            return Ok(chain);
        }
        let without_trace = SendShape {
            trace: false,
            ..without_ack_mic
        };
        push(without_trace.clone());

        // Only a route the MAC attached from its cache may be dropped; one
        // the caller attached is the caller's to keep.
        if options.source_route.is_none()
            && let Some(route) = route
        {
            let flooded = self.effective_flood_hops(peer_id, options, None);
            if flooded.is_some_and(|hops| usize::from(hops) >= route.len()) {
                push(SendShape {
                    flood_hops: flooded,
                    source_route: None,
                    provisional: false,
                    ..without_trace
                });
            }
        }
        Ok(chain)
    }

    /// The length of `payload` built in `shape`, and of its Route Retry
    /// form when the shape has one (`usize::MAX` when that form does not
    /// fit a frame at all).
    fn measure_shape(
        &self,
        destination: SendDestination<'_>,
        source: &PublicKey,
        shape: &SendShape,
        payload: &[u8],
        requested_flood_hops: Option<u8>,
    ) -> Result<(usize, Option<usize>), BuildError> {
        // The counter and salt have fixed widths, so placeholders measure
        // exactly what the real values will.
        let mut buf = [0u8; FRAME];
        let salt = shape.salted.then_some(0);
        // A group that is not configured is being measured, not sent
        // on, and every group hint is the same two octets.
        let group_hint = destination.group().map(|key| {
            self.groups
                .lookup_by_key(key)
                .map_or(GroupHint([0; 2]), |group| group.derived.group_hint)
        });
        let frame = build_shaped(
            destination.target(group_hint),
            source,
            shape,
            0,
            salt,
            payload,
            &mut buf,
        )?;
        let len = frame.len();
        let retry_len = match (&frame, destination.peer()) {
            (ShapedFrame::Secured(packet), Some(peer)) if shape.route_retry => Some(
                ResendRecord::<FRAME>::try_new(
                    packet.as_bytes(),
                    shape.source_route.as_ref().map(|route| route.as_slice()),
                )
                .ok()
                .map(|resend| resend.with_requested_flood_hops(requested_flood_hops))
                // The flooded retry at the highest count it can carry.
                .and_then(|resend| {
                    self.synthesize_route_retry_resend(
                        peer,
                        &resend,
                        super::LAST_FLOODED_ROUTE_RETRY,
                        None,
                    )
                })
                .map_or(usize::MAX, |retry| retry.frame.len()),
            ),
            _ => None,
        };
        Ok((len, retry_len))
    }

    /// The first shape in `chain` that `payload` fits: within the shape's
    /// limit, and with a retry form within the traced limit when it has one.
    pub(super) fn choose_send_shape(
        &self,
        destination: SendDestination<'_>,
        source: &PublicKey,
        chain: &ShapeChain,
        payload: &[u8],
        requested_flood_hops: Option<u8>,
    ) -> Result<SendShape, SendError> {
        let mut last_error = BuildError::BufferTooSmall;
        for shape in chain {
            match self.measure_shape(destination, source, shape, payload, requested_flood_hops) {
                Ok((len, retry_len))
                    if len <= self.shape_limit(shape)
                        && retry_len.is_none_or(|retry| retry < self.max_frame()) =>
                {
                    return Ok(shape.clone());
                }
                Ok(_) | Err(BuildError::BufferTooSmall) => {}
                Err(error) => last_error = error,
            }
        }
        Err(SendError::Build(last_error))
    }
}
