//! Rust-owned mobile mesh session.
//!
//! The platform adapter moves complete raw frames between this object and a
//! ULCP transport. It never constructs MAC commands, advances counters,
//! or correlates ping replies.

use core::{
    cell::{Cell, RefCell},
    marker::PhantomData,
    pin::Pin,
    task::{Context, Poll},
};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, VecDeque},
    fmt,
    rc::Rc,
    sync::{
        Arc, Mutex, OnceLock, PoisonError,
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
        mpsc as std_mpsc,
    },
    time::Duration,
};

use embedded_hal_async::delay::DelayNs;
use tokio::sync::{Notify, mpsc, oneshot};
use umsh_core::{GroupKey, NodeHint, PayloadType, PublicKey, ShortGroupId};
use umsh_crypto::{
    CryptoEngine, NodeIdentity,
    software::{SoftwareAes, SoftwareIdentity, SoftwareSha256},
};
use umsh_hal::{
    CadPolicy, Clock, CounterStore, KeyValueStore, Radio, RxBuffered, RxInfo, RxOrigin, Snr,
    TxError, TxOptions,
};
use umsh_mac::{
    Mac, MacHandle, OperatingPolicy, ReceivedPacketRef, RepeaterConfig, RepeaterMode,
    SendDestination, SendOptions,
};
use umsh_node::meet::MeetCommand;
use umsh_node::{
    Host, LocalNode, MacBackend, NodeCapabilities, NodeIdentityPayload, NodeIdentityProfile,
    NodeRole, PfsSessionRecord, PongMetadata, Transport,
    location::{MAX_PRECISION, NodeLocation},
};
use umsh_sync::AsyncRefCell;
use umsh_text::chat::{GroupRegistry, Seeds, TextSource};
use umsh_text::engine::sequence::MessageHandle;
use umsh_text::engine::{ArchiveResult, MAX_FRAME};
use umsh_text::model::ConversationKey;
use umsh_text::node_adapter::{
    self, BudgetQuery, Inbound, InboundText, RxSummary, TransmitPolicy, TransmitQueue,
    WellKnownGroups, group_send_options, payload_budget, with_flood_reach,
};
use umsh_ulcp::{frame, ids::prop, items};

use crate::meet::{MeetRequest, MobileMeetStateRecord, PhoneMeeting};
use crate::mobile_chat::{
    ChatDrain, ComposeFailure, MobileChatAliasRecord, MobileChatArchiveLookupRecord,
    MobileChatArchiveRecord, MobileChatArchiveResultKind, MobileChatCheckpointRecord,
    MobileChatComposeBatchRecord, MobileChatDeliveryRecord, MobileChatDirection,
    MobileChatMutationKind, MobileChatMutationRecord, MobileChatOriginalRef, MobileChatPartial,
    MobileChatPartsRequestRecord, MobileChatPartsRequestState, MobileChatPresence,
    MobileChatRegardingRef, MobileChatRepeatRecord, MobileChatResendRecord,
    MobileChatRxMetadataRecord, MobileChatSenderResolutionRecord, MobileChatState, NotInPlace,
};
use crate::store::{MobileAppStore, MobileChatChangesRecord};
use crate::ulcp::{MobileAnnouncementRecord, UlcpPropertyFrameRecord, UlcpSyncRecord, refusal};
use crate::{MobileCounterStore, MobileError, MobileIdentity};

mod chat_store;
mod pfs;
#[cfg(test)]
mod refusal_tests;
mod senders;

#[cfg(test)]
pub(crate) use chat_store::ChatStoreFaults;
use chat_store::{ChatStore, ChatStoreCommand};
pub use chat_store::{MobileChatSendError, MobileChatSendRequest};
pub use pfs::{MobilePfsOutcome, MobilePfsPhase, MobilePfsSessionRecord};
pub(crate) use senders::SENDERS;

const MAX_FRAME_SIZE: usize = 256;
const DEFAULT_FRAME_TIME_MS: u32 = 800;

/// Flood-hop ceiling the phone starts with for the traffic it originates.
pub const DEFAULT_FLOOD_HOPS: u8 = 10;
/// Flood-hop budget a beacon starts with. A beacon exists to publish a
/// path, so it has to travel far enough for there to be a path worth
/// publishing—but it goes out on a timer, so it is held shorter than a
/// send somebody asked for.
pub const DEFAULT_BEACON_FLOOD_HOPS: u8 = 5;

/// How far the phone lets the traffic it originates travel.
///
/// Both are `FHOPS_REM` budgets: the count of repeaters a frame may still
/// cross, capped by what the nibble can carry. Zero sends no flood-hop
/// field at all, which is a frame only direct neighbors hear.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FloodHopSettings {
    /// Ceiling on anything sent because somebody asked: direct and group
    /// messages, pings, identity and management requests, and a manual
    /// advertisement. A ceiling rather than a fixed value—the MAC narrows a
    /// unicast to what an established route to the peer actually costs.
    default_hops: u8,
    /// Budget on a scheduled beacon.
    beacon_hops: u8,
}

impl Default for FloodHopSettings {
    fn default() -> Self {
        Self {
            default_hops: DEFAULT_FLOOD_HOPS,
            beacon_hops: DEFAULT_BEACON_FLOOD_HOPS,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Error)]
pub enum MobileMeshError {
    InvalidPeer,
    SessionUnavailable,
    OperationInProgress,
    CounterPersistenceFailed,
    SendFailed,
    ChatComposeFailed,
    ChatBatchMissing,
    /// A group key was not exactly 32 octets.
    InvalidGroupKey,
    /// The MAC's group table is full.
    GroupCapacity,
    /// The conversation address was malformed, or named a group this
    /// session holds no key for.
    UnknownConversation,
    /// A shared location did not name a place: a non-finite or
    /// out-of-range coordinate, or a precision the cell code cannot
    /// carry.
    InvalidLocation,
    /// A management request does not fit one Node Management payload, or
    /// asked for nothing at all.
    InvalidRequest,
    /// An addressed ask went out and nothing came back before its
    /// deadline.
    NoAnswer,
    /// A route named something other than two-octet repeater hints, or more
    /// of them than a frame carries.
    InvalidRoute,
    /// A message could not be sent again under its wire ID: its stream has
    /// moved past it. It can only go again as a new message.
    ChatResendNotInPlace,
}

impl fmt::Display for MobileMeshError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidPeer => "MESH_INVALID_PEER",
            Self::SessionUnavailable => "MESH_SESSION_UNAVAILABLE",
            Self::OperationInProgress => "MESH_OPERATION_IN_PROGRESS",
            Self::CounterPersistenceFailed => "MESH_COUNTER_PERSISTENCE_FAILED",
            Self::SendFailed => "MESH_SEND_FAILED",
            Self::ChatComposeFailed => "MESH_CHAT_COMPOSE_FAILED",
            Self::ChatBatchMissing => "MESH_CHAT_BATCH_MISSING",
            Self::InvalidGroupKey => "MESH_INVALID_GROUP_KEY",
            Self::GroupCapacity => "MESH_GROUP_CAPACITY",
            Self::UnknownConversation => "MESH_UNKNOWN_CONVERSATION",
            Self::InvalidLocation => "MESH_INVALID_LOCATION",
            Self::InvalidRequest => "MESH_INVALID_REQUEST",
            Self::NoAnswer => "MESH_NO_ANSWER",
            Self::InvalidRoute => "MESH_INVALID_ROUTE",
            Self::ChatResendNotInPlace => "MESH_CHAT_RESEND_NOT_IN_PLACE",
        })
    }
}

impl std::error::Error for MobileMeshError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum MobileMeshPingOutcome {
    Reply,
    TimedOut,
    Failed,
    /// A newer ping to the same peer replaced this one before it was
    /// answered.
    Canceled,
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct MobileMeshPingEventRecord {
    pub operation_id: u64,
    pub outcome: MobileMeshPingOutcome,
    pub round_trip_milliseconds: Option<u64>,
    /// Radio links the response crossed, counting the final one into this
    /// device: a direct response is one hop. Absent on a reply that was
    /// source-routed without a complete trace—it crossed hops nobody
    /// recorded, so no count is claimed.
    pub hop_count: Option<u8>,
    /// Authenticated intermediate-repeater hints, the repeater nearest this
    /// device first. The two endpoints are not included. When the
    /// response's trace lost hops in transit, only the nearest ones, and
    /// `trace_truncated` says so.
    pub route_hints: Vec<Vec<u8>>,
    /// How each repeater in `route_hints` heard the node one step farther
    /// from this device, entry for entry. Empty unless the response carried
    /// a trace signal that pairs one-to-one with its trace route.
    pub trace_signal: Vec<MobileTraceSignalRecord>,
    /// Signal measurements for the final radio hop into this device.
    pub rssi_dbm: Option<i16>,
    pub snr_centibels: Option<i16>,
    pub lqi: Option<u8>,
    /// The reply answered the ping's Route Retry, not its first send: the
    /// first attempt was lost on the way out or its acknowledgment on the
    /// way back.
    pub via_route_retry: bool,
    /// Whether the response's trace lost the hops nearest the peer in
    /// transit, so `route_hints` is not the whole path.
    #[uniffi(default)]
    pub trace_truncated: bool,
    /// The way the ping went out, as the peer reported hearing it. Absent
    /// when the peer answered with a bare acknowledgment, and on a ping
    /// down an explicit path, which asks for no report.
    #[uniffi(default)]
    pub forward: Option<MobileMeshPingLegRecord>,
}

/// One way a ping crossed, as its trace recorded it.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct MobileMeshPingLegRecord {
    /// Radio links the leg crossed, counting the final one: a direct leg is
    /// one hop. Absent when it was source-routed without a complete trace.
    pub hop_count: Option<u8>,
    /// The repeaters the trace names, nearest this device first. When the
    /// trace lost hops in transit, only the ones nearest this device on the
    /// way back, and the ones nearest the peer on the way out.
    pub route_hints: Vec<Vec<u8>>,
    /// How each repeater in `route_hints` heard the hop into it, entry for
    /// entry, or empty when the trace carried no signal.
    pub trace_signal: Vec<MobileTraceSignalRecord>,
    /// Whether the trace lost the hops nearest the leg's sender in transit.
    pub truncated: bool,
    /// How the final hop's receiver heard it. Both are absent when it came
    /// over a point-to-point link.
    pub rssi_dbm: Option<i16>,
    pub snr_centibels: Option<i16>,
}

impl From<&umsh_node::ForwardLeg> for MobileMeshPingLegRecord {
    fn from(leg: &umsh_node::ForwardLeg) -> Self {
        Self {
            hop_count: leg.hop_count,
            route_hints: leg.route_hints.iter().map(|hint| hint.0.to_vec()).collect(),
            trace_signal: leg
                .trace_signal
                .iter()
                .copied()
                .map(MobileTraceSignalRecord::from)
                .collect(),
            truncated: leg.trace_truncated,
            rssi_dbm: leg.rssi_dbm,
            snr_centibels: leg.snr_centibels,
        }
    }
}

impl MobileMeshPingEventRecord {
    /// The way back, as a leg.
    pub(crate) fn back_leg(&self) -> MobileMeshPingLegRecord {
        MobileMeshPingLegRecord {
            hop_count: self.hop_count,
            route_hints: self.route_hints.clone(),
            trace_signal: self.trace_signal.clone(),
            truncated: self.trace_truncated,
            rssi_dbm: self.rssi_dbm,
            snr_centibels: self.snr_centibels,
        }
    }
}

/// The record of a ping answered as `metadata` says.
fn ping_reply_record(operation_id: u64, metadata: &PongMetadata) -> MobileMeshPingEventRecord {
    MobileMeshPingEventRecord {
        operation_id,
        outcome: MobileMeshPingOutcome::Reply,
        round_trip_milliseconds: Some(metadata.round_trip_ms),
        hop_count: metadata.hop_count,
        route_hints: metadata
            .route_hints
            .iter()
            .map(|hint| hint.0.to_vec())
            .collect(),
        trace_signal: metadata
            .trace_signal
            .iter()
            .copied()
            .map(MobileTraceSignalRecord::from)
            .collect(),
        rssi_dbm: metadata.rssi_dbm,
        snr_centibels: metadata.snr_centibels,
        lqi: metadata.lqi,
        via_route_retry: metadata.via_route_retry,
        trace_truncated: metadata.trace_truncated,
        forward: metadata.forward.as_ref().map(MobileMeshPingLegRecord::from),
    }
}

/// One repeater's reading of the hop it received a response over. Both
/// fields are absent when the repeater received it over a point-to-point
/// link—a bridge—and measured nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Record)]
pub struct MobileTraceSignalRecord {
    pub rssi_dbm: Option<i16>,
    pub snr_centibels: Option<i16>,
}

impl From<umsh_core::options::HopSignal> for MobileTraceSignalRecord {
    fn from(entry: umsh_core::options::HopSignal) -> Self {
        Self {
            rssi_dbm: entry.rssi_dbm(),
            snr_centibels: entry.snr_centibels(),
        }
    }
}

/// How a Node Management operation ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum MobileMeshManagementOutcome {
    /// Not an ending: the operation is still running. Emitted while a
    /// device works through an answer larger than one frame, or while a
    /// whole-device read crawls; `remaining_octets` is what the device
    /// says it is still holding back.
    Progress,
    /// The device answered, and `answers` is what it said.
    Replied,
    /// A reset-class command, which a device answers with nothing at all.
    /// The acknowledgment is the completion.
    Acknowledged,
    /// The device acknowledged the request but never answered it. A device
    /// that does not list this phone as an administrator answers with
    /// silence rather than a refusal, so this is also how that arrives.
    TimedOut,
    /// The request was never acknowledged: the MAC gave up on reaching the
    /// device. Over LoRa this is the ordinary shape of "out of range", not
    /// a malfunction.
    Unreachable,
    /// The operation could not be carried: a target the node could not
    /// address, or an answer that could not be read.
    Failed,
    /// `cancel_management` stopped the operation before it ended.
    Canceled,
}

/// What occupied one position of a management answer.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct MobileMeshManagementAnswerRecord {
    pub property_id: u32,
    /// What the device reports the property is worth. A write is echoed
    /// with the value the device actually kept, which is not always the
    /// one that was sent.
    pub value: Option<Vec<u8>>,
    /// The status that stood in place of a value: refused, absent, or out
    /// of an administrator's reach.
    pub status_code: Option<u32>,
    /// `status_code` when it refuses the request. `ALREADY` and
    /// `ITEM_NOT_FOUND` are not refusals: the device holds what was asked
    /// for.
    pub refusal: Option<u32>,
}

/// One report from an operation started with a `begin_management_*` call.
///
/// Several may arrive for one `operation_id`: any number of `Progress`
/// reports, then exactly one ending.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct MobileMeshManagementEventRecord {
    pub operation_id: u64,
    /// Canonical Base58 address of the device being managed.
    pub peer_address: String,
    pub outcome: MobileMeshManagementOutcome,
    /// The answers, in the order they were asked for.
    pub answers: Vec<MobileMeshManagementAnswerRecord>,
    /// The status when the device answered the whole exchange with one—
    /// what a save or a whole-table write reports.
    pub status_code: Option<u32>,
    /// `status_code` when it refuses the request, as for an answer.
    pub refusal: Option<u32>,
    /// Octets the device has yet to return of the answer it is part-way
    /// through, as of the last frame it sent.
    pub remaining_octets: Option<u32>,
    /// Properties a read has yet to ask for. Only `begin_management_fetch`
    /// reports it, and only while it is running.
    pub properties_remaining: Option<u32>,
}

/// What a reset-class command puts back.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum MobileMeshResetScope {
    /// `CMD_RST`: protocol state, leaving configuration alone.
    Protocol,
    /// `CMD_RESTORE`: the saved snapshot, discarding unsaved changes.
    Restore,
    /// `CMD_REBOOT`: nothing. The device power-cycles and comes back as
    /// itself, with everything it had persisted. A device without
    /// `CAP_REBOOT` answers `STATUS_UNIMPLEMENTED` rather than silence,
    /// which is the one reply this scope can produce.
    Reboot,
    /// `CMD_FACTORY_RESET`: everything, including the device's identity.
    /// A device that has forgotten its identity is a different node, and
    /// no longer reachable at the address this operation was sent to.
    Factory,
}

/// One position of a multi-property write.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct MobileMeshPropertyWriteRecord {
    pub property_id: u32,
    pub value: Vec<u8>,
}

/// The writes that state a whole device configuration, ordered, for a
/// device being configured across the mesh.
///
/// A phone holding a device open writes a configuration through
/// `MobileUlcpSession::configure_device`, which owns the ordering—the
/// PHY goes down first and comes back up last—and closes with a save.
/// An administrator has no session to hand a record to, only the record
/// its read produced, so it asks for the same writes here and sends them
/// with [`MobileMeshSession::begin_management_set_many`]. The reduction is
/// literally the same code, which is the point: the two paths cannot
/// drift into configuring a device differently.
///
/// `reported` is the device as a completed read found it. Its
/// capabilities decide which fields must be present, and the properties
/// it would not report are left out—writing one of those fails, and a
/// device fails the write it is on rather than the ones after it.
#[uniffi::export]
pub fn ulcp_device_config_writes(
    configuration: crate::ulcp::UlcpDeviceConfigRecord,
    reported: UlcpSyncRecord,
) -> Result<Vec<MobileMeshPropertyWriteRecord>, MobileMeshError> {
    let values = crate::ulcp::device_config_writes(configuration, &reported)
        .map_err(|_| MobileMeshError::InvalidRequest)?;
    Ok(values
        .into_iter()
        .map(|(property_id, value)| MobileMeshPropertyWriteRecord { property_id, value })
        .collect())
}

/// How the MAC will address the next frame sent to a peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum MobileMeshRouteKind {
    /// Nothing has been learned for this peer, so the next send falls back to
    /// the default delivery mode. Also reported for a peer the MAC does not
    /// have registered at all.
    Unknown,
    /// The peer answered without any intermediate repeater.
    Direct,
    /// An explicit source route, learned by reversing an inbound trace route.
    Source,
    /// Flood delivery with a learned hop budget.
    Flood,
}

/// The route the MAC currently has cached for one peer.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct MobileMeshRouteRecord {
    pub kind: MobileMeshRouteKind,
    /// Repeater hints in source-to-destination order. Populated for `Source`
    /// routes only; the two endpoints are not included.
    pub hints: Vec<Vec<u8>>,
    /// Distance to the peer in hops, the number a ping reply reports: one
    /// for a direct peer, one more than `hints` for a source route, one more
    /// than `flood_hops` for a flood route. `None` when nothing is cached.
    pub hop_count: Option<u8>,
    /// Flood hops (`FHOPS_ACC`) carried by a `Flood` route, the raw wire
    /// value; one less than `hop_count`.
    pub flood_hops: Option<u8>,
    /// Two-octet region codes learned with a `Flood` route.
    pub flood_regions: Vec<Vec<u8>>,
    /// How much longer the route is held against learning and failure;
    /// `None` when it is not held.
    pub hold_remaining_ms: Option<u64>,
    /// The held route's flood allowance past its end; `None` when nothing
    /// is held.
    pub hold_flood_hops: Option<u8>,
    /// Consecutive sends on the held route that missed and were then
    /// acknowledged through the flood fallback. Zero when nothing is held.
    pub fallback_acks: u8,
    /// How long ago an acknowledgment last came back for a send on this
    /// route.
    pub confirmed_age_ms: Option<u64>,
    /// The best path learned while the route was held, flattened because a
    /// record cannot contain itself: its kind, its repeater hints in send
    /// order, and its distance in hops.
    pub candidate_kind: Option<MobileMeshRouteKind>,
    pub candidate_hints: Vec<Vec<u8>>,
    pub candidate_hop_count: Option<u8>,
}

impl MobileMeshRouteRecord {
    fn unknown() -> Self {
        Self {
            kind: MobileMeshRouteKind::Unknown,
            hints: Vec::new(),
            hop_count: None,
            flood_hops: None,
            flood_regions: Vec::new(),
            hold_remaining_ms: None,
            hold_flood_hops: None,
            fallback_acks: 0,
            confirmed_age_ms: None,
            candidate_kind: None,
            candidate_hints: Vec::new(),
            candidate_hop_count: None,
        }
    }
}

impl From<Option<umsh_mac::PeerRouteStatus>> for MobileMeshRouteRecord {
    fn from(status: Option<umsh_mac::PeerRouteStatus>) -> Self {
        let Some(status) = status else {
            return Self::unknown();
        };
        let candidate = status.candidate.map(|route| Self::from(Some(route)));
        Self {
            hold_remaining_ms: status.hold_remaining_ms,
            hold_flood_hops: status.hold_flood_hops,
            fallback_acks: status.fallback_acks,
            confirmed_age_ms: status.confirmed_age_ms,
            candidate_kind: candidate.as_ref().map(|route| route.kind),
            candidate_hop_count: candidate.as_ref().and_then(|route| route.hop_count),
            candidate_hints: candidate.map(|route| route.hints).unwrap_or_default(),
            ..Self::from(status.route)
        }
    }
}

/// Repeater hints as they cross the binding, in send order, checked into
/// a route a frame can carry.
fn repeater_hints(hints: &[Vec<u8>]) -> Result<Vec<umsh_core::RepeaterHint>, MobileMeshError> {
    if hints.len() > umsh_mac::CachedRoute::MAX_HINTS {
        return Err(MobileMeshError::InvalidRoute);
    }
    hints
        .iter()
        .map(|hint| {
            <[u8; 2]>::try_from(hint.as_slice())
                .map(umsh_core::RepeaterHint)
                .map_err(|_| MobileMeshError::InvalidRoute)
        })
        .collect()
}

/// Options for a send aimed down an explicit path rather than whatever
/// route the MAC holds: it travels the path, then floods exactly
/// `flood_hops` past its end, and traces it so the answer has a way home.
/// An empty path is a direct send.
fn explicit_route_options(
    options: SendOptions,
    route: &[umsh_core::RepeaterHint],
    flood_hops: u8,
) -> Result<SendOptions, MobileMeshError> {
    let options = if route.is_empty() {
        options
    } else {
        options
            .try_with_source_route(route)
            .map_err(|_| MobileMeshError::InvalidRoute)?
    };
    // Last: try_with_source_route back-fills a flood budget, and a path that
    // does not work should say so rather than flood further than asked.
    Ok(options.with_trace().with_route_slack(flood_hops))
}

/// A path chosen by hand: repeaters in send order, then a flood allowance
/// past the last of them. No repeaters is a direct path.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct MobileMeshExplicitPath {
    pub hints: Vec<Vec<u8>>,
    pub flood_hops: u8,
}

impl MobileMeshExplicitPath {
    fn checked(&self) -> Result<(Vec<umsh_core::RepeaterHint>, u8), MobileMeshError> {
        if self.flood_hops > umsh_mac::MAX_FLOOD_HOPS {
            return Err(MobileMeshError::InvalidRoute);
        }
        Ok((repeater_hints(&self.hints)?, self.flood_hops))
    }
}

impl From<Option<umsh_mac::CachedRoute>> for MobileMeshRouteRecord {
    fn from(route: Option<umsh_mac::CachedRoute>) -> Self {
        let hop_count = route.as_ref().map(umsh_mac::CachedRoute::hop_count);
        match route {
            None => Self::unknown(),
            Some(umsh_mac::CachedRoute::Direct) => Self {
                kind: MobileMeshRouteKind::Direct,
                hop_count,
                ..Self::unknown()
            },
            Some(umsh_mac::CachedRoute::Source(hints)) => Self {
                kind: MobileMeshRouteKind::Source,
                hints: hints.iter().map(|hint| hint.0.to_vec()).collect(),
                hop_count,
                ..Self::unknown()
            },
            Some(umsh_mac::CachedRoute::Flood {
                flood_hops,
                regions,
            }) => Self {
                kind: MobileMeshRouteKind::Flood,
                hop_count,
                flood_hops: Some(flood_hops),
                flood_regions: regions.iter().map(|region| region.to_vec()).collect(),
                ..Self::unknown()
            },
        }
    }
}

/// A node-identity bundle received over the mesh, either as an
/// advertisement or as the reply to an Identity Request.
///
/// Only frames whose sender the MAC could name are surfaced, and never one
/// that arrived late, behind a newer frame from the same sender: its claims
/// may be older than what the platform already keeps. How the claims may be
/// trusted depends on how they arrived, which is what
/// `source_authenticated` reports.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct MobileMeshAdvertisementRecord {
    /// Canonical Base58 address of the claimed sender.
    pub peer_address: String,
    /// Raw node-identity payload bytes (without the payload-type byte),
    /// decodable with `decode_node_identity`.
    pub payload: Vec<u8>,
    /// Whether the MAC authenticated the sender of the frame that carried
    /// this bundle: the frame's signature verified, or a unicast's MIC
    /// authenticated it.
    ///
    /// When `true` the claims are the sender's own, and an `Unsigned`
    /// bundle is trustworthy. When `false` the frame proves nothing about
    /// who wrote the bundle, a group's MIC included, since any member of
    /// the group holds its key; the platform must then require a `Valid`
    /// embedded signature before trusting any claim.
    pub source_authenticated: bool,
}

/// One repeater a repeater told this phone about, from a Peer Repeaters
/// Response.
///
/// Everything past the hint is optional because the answering node reports
/// only what it has: an identity supplies the name, position, and regions; a
/// reception supplies the signal; neither supplies the other. A hop that has
/// only been heard is named by a two-byte repeater hint, which is all a trace
/// reveals about it.
#[derive(Clone, Debug, PartialEq, uniffi::Record)]
pub struct MobileMeshPeerRepeaterRecord {
    /// Three bytes when an identity named the peer, two when only a
    /// reception did.
    pub hint: Vec<u8>,
    pub name: Option<String>,
    pub rssi_dbm: Option<i16>,
    /// Signal-to-noise ratio in quarter-decibel steps, as the wire carries
    /// it.
    pub snr_quarter_db: Option<i16>,
    /// Minutes since the answering node last heard from this peer.
    pub last_heard_minutes: Option<u16>,
    /// Center of the cell the peer's identity disclosed, decoded here the
    /// way a node identity's position is, so the platform never handles a
    /// raw cell. Absent when the entry carried no location.
    pub latitude_degrees: Option<f64>,
    pub longitude_degrees: Option<f64>,
    /// The cell's precision in encoded bytes, for the cell-size helpers.
    pub location_precision: Option<u8>,
    /// The 2-octet flood-forwarding codes the peer advertised.
    pub region_codes: Vec<Vec<u8>>,
}

/// One page of a repeater's Peer Repeaters listing, as it answered.
///
/// A page is all one ask buys. Following `next_cursor` is the caller's
/// decision each time, because each page costs the mesh airtime and the
/// operator may have seen enough.
#[derive(Clone, Debug, PartialEq, uniffi::Record)]
pub struct MobileMeshPeerRepeatersPageRecord {
    pub entries: Vec<MobileMeshPeerRepeaterRecord>,
    /// How many peers the whole listing holds, when the page said.
    pub total: Option<u8>,
    /// Opaque; hand it back to ask for the page after this one. Absent on
    /// the final page.
    pub next_cursor: Option<Vec<u8>>,
}

/// The position this phone is willing to put in its identity.
///
/// Precision is the disclosure decision: the wire format carries a cell,
/// not a point, and the coordinate is reduced to that cell before it goes
/// anywhere. The platform hands over its best reading and the chosen cell
/// size; the truncation happens here, on this side of every send.
#[derive(Clone, Copy, Debug, PartialEq, uniffi::Record)]
pub struct MobileMeshSharedLocationRecord {
    pub latitude_degrees: f64,
    pub longitude_degrees: f64,
    /// Cell-code precision in bytes, 1–7. `ulcp_location_cell_meters`
    /// names the cell size each buys.
    pub precision_bytes: u8,
}

/// Evidence that a peer was on the air, emitted for every accepted frame
/// regardless of what it carried.
///
/// A beacon is the case this exists for: it has no payload, so it produces no
/// advertisement, no message, and no ping reply, yet it is the cheapest
/// possible proof that a node is still reachable. Presence is not a claim
/// about content, so nothing here needs to be authenticated to be useful—
/// it says only that a frame naming this sender was accepted.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct MobileMeshPeerHeardRecord {
    /// Canonical Base58 address of the sender, when the frame named a full
    /// public key or the MAC could resolve one. `None` for a hint-only
    /// source, which the platform may still resolve against its own peer
    /// list—see `node_hint`.
    pub peer_address: Option<String>,
    /// The 3-byte source node hint, when the frame carried one. Hints are
    /// ambiguous by design: a platform matching one against saved peers must
    /// treat a multi-way match as no match at all.
    pub node_hint: Option<Vec<u8>>,
    /// Whether the MAC authenticated this frame's sender. A beacon is an
    /// unauthenticated broadcast, so this is usually `false`; it is reported
    /// so the platform can tell "a frame claiming to be from X" from "a frame
    /// proven to be from X".
    pub source_authenticated: bool,
}

/// Platform-side listener invoked when `poll_update` has new data waiting.
///
/// Called on the worker thread; implementations must only schedule a drain
/// on their own executor and return. Notifications are coalesced: at most
/// one call fires per pending-to-drained cycle, so a burst of protocol
/// activity costs one crossing, and the platform needs no polling cadence.
#[uniffi::export(with_foreign)]
pub trait MobileMeshWakeListener: Send + Sync {
    fn on_update_pending(&self);
}

/// A platform listener told that a `poll_update` has something for it.
pub(crate) trait UpdateListener: Send + Sync {
    fn update_pending(&self);
}

impl UpdateListener for dyn MobileMeshWakeListener {
    fn update_pending(&self) {
        self.on_update_pending();
    }
}

/// Coalescing wake flag shared between the producers of an object's
/// updates and its `poll_update`. `notify` fires the listener only on the
/// false-to-true transition; `drained` re-arms it.
pub(crate) struct WakeSignal<L: ?Sized + UpdateListener = dyn MobileMeshWakeListener> {
    pending: AtomicBool,
    listener: Mutex<Option<Arc<L>>>,
}

impl<L: ?Sized + UpdateListener> WakeSignal<L> {
    pub(crate) fn new() -> Self {
        Self {
            pending: AtomicBool::new(false),
            listener: Mutex::new(None),
        }
    }

    pub(crate) fn notify(&self) {
        if self.pending.swap(true, Ordering::AcqRel) {
            return;
        }
        let listener = self
            .listener
            .lock()
            .ok()
            .and_then(|slot| slot.as_ref().cloned());
        if let Some(listener) = listener {
            listener.update_pending();
        }
    }

    pub(crate) fn drained(&self) {
        self.pending.store(false, Ordering::Release);
    }

    pub(crate) fn set_listener(&self, listener: Option<Arc<L>>) {
        let already_pending = {
            let Ok(mut slot) = self.listener.lock() else {
                return;
            };
            *slot = listener.clone();
            self.pending.load(Ordering::Acquire)
        };
        // Data enqueued before registration must not wait for the next
        // protocol event to surface.
        if already_pending && let Some(listener) = listener {
            listener.update_pending();
        }
    }
}

/// Frames waiting for the platform to carry them to the radio. The MAC
/// hands over one at a time and waits for its result, so this is slack.
const OUTBOUND_DEPTH: usize = 64;
/// Ping, management and advertisement reports waiting for `poll_update`.
const REPORT_DEPTH: usize = 256;
/// Chat effects waiting for the chat store. They wait for one to be
/// attached, and while it retries a batch it could not store, so this is
/// deep.
const CHAT_EVENT_DEPTH: usize = 4096;
/// Distinct senders heard between two polls.
const HEARD_MAX: usize = 256;
/// Requests from the platform waiting for the worker.
const COMMAND_DEPTH: usize = 256;
/// Received frames waiting for the MAC.
const INBOUND_DEPTH: usize = 64;

/// What fell off the session's bounded queues because the platform or the
/// worker fell behind, by queue, until a poll logs it.
struct Dropped {
    counts: [AtomicU64; Dropped::KINDS.len()],
}

impl Dropped {
    const KINDS: [&'static str; 7] = [
        "outbound frames",
        "ping reports",
        "management reports",
        "advertisements",
        "heard senders",
        "chat events",
        "received frames",
    ];
    const OUTBOUND: usize = 0;
    const PINGS: usize = 1;
    const MANAGEMENT: usize = 2;
    const ADVERTISEMENTS: usize = 3;
    const HEARD: usize = 4;
    const CHAT: usize = 5;
    const INBOUND: usize = 6;

    fn new() -> Self {
        Self {
            counts: core::array::from_fn(|_| AtomicU64::new(0)),
        }
    }

    fn count(&self, kind: usize) {
        self.counts[kind].fetch_add(1, Ordering::Relaxed);
    }

    /// A line for each queue that dropped anything since the last report.
    fn report(&self) -> Vec<String> {
        self.counts
            .iter()
            .zip(Self::KINDS)
            .filter_map(|(count, kind)| match count.swap(0, Ordering::Relaxed) {
                0 => None,
                n => Some(format!("dropped {n} {kind}: the queue was full")),
            })
            .collect()
    }
}

/// A producer end of a bounded queue that arms the wake signal on every
/// enqueue. A full queue drops the value and counts it.
struct NotifyingSender<T> {
    tx: std_mpsc::SyncSender<T>,
    wake: Arc<WakeSignal>,
    dropped: Arc<Dropped>,
    kind: usize,
    /// Also told of each value queued, for a consumer other than the
    /// platform: the chat store, or the radio driver.
    ready: Option<Arc<dyn QueueConsumer>>,
}

/// A consumer of one of the session's queues other than the platform's
/// `poll_update`.
trait QueueConsumer: Send + Sync {
    /// A value was queued, or dropped because the queue was full. Returns
    /// whether this consumer drains the queue, so the platform need not be
    /// woken for it.
    fn queued(&self) -> bool;
}

/// The chat store's wakeup. The platform is woken as well: it reads what
/// the store changed.
impl QueueConsumer for Notify {
    fn queued(&self) -> bool {
        self.notify_one();
        false
    }
}

/// Told when the session has outbound frames for a radio driver.
pub(crate) trait MeshOutboundListener: Send + Sync {
    /// Called on the worker thread; must only schedule a drain and return.
    fn outbound_ready(&self);
}

/// Where outbound frames go: to the platform's `poll_update`, or, once a
/// radio driver is attached, to that driver alone.
struct OutboundRoute {
    driver: Mutex<Option<Arc<dyn MeshOutboundListener>>>,
}

impl OutboundRoute {
    fn driver(&self) -> Option<Arc<dyn MeshOutboundListener>> {
        self.driver
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl QueueConsumer for OutboundRoute {
    fn queued(&self) -> bool {
        // Called outside the lock: the listener crosses to another thread.
        let Some(driver) = self.driver() else {
            return false;
        };
        driver.outbound_ready();
        true
    }
}

impl<T> Clone for NotifyingSender<T> {
    fn clone(&self) -> Self {
        Self {
            tx: self.tx.clone(),
            wake: self.wake.clone(),
            dropped: self.dropped.clone(),
            kind: self.kind,
            ready: self.ready.clone(),
        }
    }
}

impl<T> NotifyingSender<T> {
    fn send(&self, value: T) -> Result<(), std_mpsc::TrySendError<T>> {
        let sent = self.tx.try_send(value);
        if let Err(std_mpsc::TrySendError::Full(_)) = &sent {
            self.dropped.count(self.kind);
        }
        let consumed = match &sent {
            Err(std_mpsc::TrySendError::Disconnected(_)) => false,
            _ => self.ready.as_ref().is_some_and(|ready| ready.queued()),
        };
        // Even a drop wakes the platform: it is behind, and should drain.
        if !consumed {
            self.wake.notify();
        }
        sent
    }
}

/// A bounded queue of `depth` whose producer end arms `wake`.
fn notifying_channel<T>(
    depth: usize,
    wake: &Arc<WakeSignal>,
    dropped: &Arc<Dropped>,
    kind: usize,
) -> (NotifyingSender<T>, Mutex<std_mpsc::Receiver<T>>) {
    let (tx, rx) = std_mpsc::sync_channel(depth);
    let sender = NotifyingSender {
        tx,
        wake: wake.clone(),
        dropped: dropped.clone(),
        kind,
        ready: None,
    };
    (sender, Mutex::new(rx))
}

/// The latest of something that is reported whole each time, so only the
/// latest matters: set by the worker, taken by `poll_update`.
struct Slot<T> {
    value: Mutex<Option<T>>,
    wake: Arc<WakeSignal>,
}

impl<T> Slot<T> {
    fn new(wake: &Arc<WakeSignal>) -> Self {
        Self {
            value: Mutex::new(None),
            wake: wake.clone(),
        }
    }

    fn set(&self, value: T) {
        *self.value.lock().unwrap_or_else(PoisonError::into_inner) = Some(value);
        self.wake.notify();
    }

    fn take(&self) -> Option<T> {
        self.value
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }
}

/// The senders heard since the last poll, each once, in the order first
/// heard. Hearing one again proves no more than that it is there; it is
/// marked authenticated if any of its frames was.
struct HeardSlot {
    heard: Mutex<Vec<MobileMeshPeerHeardRecord>>,
    wake: Arc<WakeSignal>,
    dropped: Arc<Dropped>,
}

impl HeardSlot {
    fn new(wake: &Arc<WakeSignal>, dropped: &Arc<Dropped>) -> Self {
        Self {
            heard: Mutex::new(Vec::new()),
            wake: wake.clone(),
            dropped: dropped.clone(),
        }
    }

    fn hear(&self, record: MobileMeshPeerHeardRecord) {
        {
            let mut heard = self.heard.lock().unwrap_or_else(PoisonError::into_inner);
            let same = heard.iter().position(|held| {
                held.peer_address == record.peer_address && held.node_hint == record.node_hint
            });
            match same {
                Some(index) => heard[index].source_authenticated |= record.source_authenticated,
                None if heard.len() < HEARD_MAX => heard.push(record),
                None => self.dropped.count(Dropped::HEARD),
            }
        }
        self.wake.notify();
    }

    fn take(&self) -> Vec<MobileMeshPeerHeardRecord> {
        core::mem::take(&mut *self.heard.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

/// Why a request that cannot wait was not taken: the worker is gone, or
/// so far behind that its queue is full.
fn command_refused<T>(error: mpsc::error::TrySendError<T>) -> MobileMeshError {
    match error {
        mpsc::error::TrySendError::Full(_) => MobileMeshError::OperationInProgress,
        mpsc::error::TrySendError::Closed(_) => MobileMeshError::SessionUnavailable,
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, uniffi::Record)]
pub struct MobileMeshSessionUpdateRecord {
    /// Complete raw UMSH frames ready for the ULCP PHY transport. Each
    /// frame must be completed after the device reports the physical radio
    /// result; queue acceptance is not transmit completion.
    pub outbound_frames: Vec<MobileMeshOutboundFrameRecord>,
    pub ping_events: Vec<MobileMeshPingEventRecord>,
    /// Reports from operations started with `begin_management_*` or
    /// `begin_remote_sync`, in the order they were produced.
    pub management_events: Vec<MobileMeshManagementEventRecord>,
    pub advertisement_events: Vec<MobileMeshAdvertisementRecord>,
    pub peer_heard_events: Vec<MobileMeshPeerHeardRecord>,
    /// What the chat effects stored since the last poll changed, when they
    /// changed anything. Chat waits for a store to be attached
    /// (`attach_chat_store`).
    pub chat_changes: Option<MobileChatChangesRecord>,
    /// The 3-byte node hints of the addresses this phone answers to besides
    /// its own, when they changed since the last poll: one per session with
    /// forward secrecy. The radio's receive filter must admit each of them
    /// (see `MobileUlcpSession::reconcile_host_destination_hints`), or it
    /// passes nothing those sessions carry.
    pub local_destination_hints: Option<Vec<Vec<u8>>>,
    /// The addresses of the direct conversations whose next message goes
    /// under a session with forward secrecy, when they changed since the
    /// last poll. A session starts with none.
    pub forward_secret_conversations: Option<Vec<String>>,
    /// Each peer's session with forward secrecy, as this phone knows it,
    /// when any changed since the last poll.
    pub pfs_sessions: Option<Vec<MobilePfsSessionRecord>>,
    /// Add Peer's contact exchange, when it changed since the last poll.
    pub meet: Option<MobileMeetStateRecord>,
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct MobileMeshOutboundFrameRecord {
    pub id: u64,
    pub data: Vec<u8>,
    /// `TX_FLAG_NOCCA`: the device should transmit this frame without the
    /// pre-transmit channel-activity check. Set for immediate MAC acks, which
    /// own the channel-access window the moment the received frame ends; clear
    /// for originated and forwarded traffic, which must listen before talking.
    pub nocca: bool,
    /// With `nocca`, the time on the radio's reception clock before which
    /// the transmission must begin to skip the check
    /// (`TX_FLAG_NOCCA_UNTIL`); `None` leaves `nocca` unbounded. Pass it to
    /// `MobileUlcpSession::transmit_raw`.
    pub nocca_until: Option<u32>,
    /// This frame's transmit power in dBm, raised by the device to the
    /// least its radio can transmit; `None` sends at the configured power.
    /// Pass it to `MobileUlcpSession::transmit_raw`.
    pub power_dbm: Option<i8>,
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct MobileMeshRxRecord {
    pub data: Vec<u8>,
    pub rssi_dbm: Option<i16>,
    pub lqi: Option<u8>,
    pub snr_cb: Option<i16>,
    /// The frame was replayed from the radio's inbound queue rather than
    /// received live; the signal fields are still the measurements taken at
    /// the original reception.
    pub was_buffered: bool,
    /// The radio already acknowledged the frame on this host's behalf.
    pub was_acknowledged: bool,
    /// Seconds the frame spent queued before delivery; zero for a live
    /// reception.
    pub age_seconds: u32,
    /// When the reception ended, on the radio's 32-bit reception clock;
    /// `None` when the radio gives no time, and the frame then earns no
    /// immediate reply.
    pub rx_end_ms: Option<u32>,
}

/// One entry for the radio's host peer-key table (`PROP_HOST_PEER_KEYS`):
/// the peer's public key and the pairwise transport keys this phone shares
/// with it, derived on demand from the phone identity.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct HostPeerKeyEntryRecord {
    pub public_key: Vec<u8>,
    pub k_enc: Vec<u8>,
    pub k_mic: Vec<u8>,
}

/// Debug intentionally omits `k_enc`/`k_mic`: entries must never leak
/// key material into logs or panic messages.
impl core::fmt::Debug for HostPeerKeyEntryRecord {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("HostPeerKeyEntryRecord")
            .field("public_key", &self.public_key)
            .finish_non_exhaustive()
    }
}

/// One peer the platform hands the session at registration.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct MobilePeerRegistrationRecord {
    /// The peer's canonical Base58 address.
    pub address: String,
    /// Whether the peer's stored advertisement says it is mobile. A live
    /// advertisement heard afterwards supersedes this.
    pub mobile: bool,
}

/// One group the platform hands the session at registration.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct MobileGroupRegistrationRecord {
    /// The 32-byte group key.
    pub key: Vec<u8>,
    /// The user's flood-hop ceiling for this group, or `None` for the
    /// session-wide default. Whatever is asked, the well-known `public`
    /// and `EMERGENCY` groups are held to the ceiling the protocol
    /// fixes for them.
    pub max_flood_hops: Option<u8>,
    /// The two-byte region code the group's floods are confined to, or
    /// `None` to leave them unconfined.
    pub region_code: Option<Vec<u8>>,
}

enum WorkerCommand {
    RegisterPeers {
        peers: Vec<(PublicKey, bool)>,
        response: oneshot::Sender<Result<(), MobileMeshError>>,
    },
    ExportHostPeerKeys {
        peers: Vec<PublicKey>,
        response: oneshot::Sender<Result<Vec<HostPeerKeyEntryRecord>, MobileMeshError>>,
    },
    RemovePeers {
        peers: Vec<PublicKey>,
        response: oneshot::Sender<Result<(), MobileMeshError>>,
    },
    RegisterGroups {
        groups: Vec<(GroupKey, Option<u8>, Option<[u8; 2]>)>,
        response: oneshot::Sender<Result<(), MobileMeshError>>,
    },
    RemoveGroupsByShortId {
        short_ids: Vec<ShortGroupId>,
        response: oneshot::Sender<Result<(), MobileMeshError>>,
    },
    Ping {
        operation_id: u64,
        peer: PublicKey,
        /// An explicit path to test, with its flood allowance past the end;
        /// `None` for the usual flood-reach ping.
        path: Option<(Vec<umsh_core::RepeaterHint>, u8)>,
    },
    Manage {
        operation_id: u64,
        peer: PublicKey,
        request: ManagementRequest,
    },
    CancelManagement {
        operation_id: u64,
    },
    RestoreChat {
        checkpoints: Vec<MobileChatCheckpointRecord>,
        response: oneshot::Sender<()>,
    },
    ComposeChat {
        conversation_address: String,
        client_token: u32,
        request: ChatComposeRequest,
        response: oneshot::Sender<Result<MobileChatComposeBatchRecord, MobileMeshError>>,
    },
    CommitChatBatch {
        batch_id: u64,
        response: oneshot::Sender<Result<(), MobileMeshError>>,
    },
    ResendChat {
        conversation_address: String,
        original: MobileChatOriginalRef,
        frames: Vec<MobileChatArchiveRecord>,
        forward_secret: bool,
        response: oneshot::Sender<Result<(), MobileMeshError>>,
    },
    RejectChatBatch {
        batch_id: u64,
        checkpoints: Vec<MobileChatCheckpointRecord>,
        response: oneshot::Sender<Result<(), MobileMeshError>>,
    },
    ChatArchiveResult {
        request_id: u32,
        kind: MobileChatArchiveResultKind,
        payload: Vec<u8>,
    },
    RequestChatRepair {
        session_id: u64,
        message: u32,
        response: oneshot::Sender<bool>,
    },
    RequestChatParts {
        partial: Box<MobileChatPartial>,
        response: oneshot::Sender<Option<(u64, u32)>>,
    },
    Advertise {
        name: Option<String>,
        timestamp: Option<u32>,
        /// Whether this is the phone's own schedule speaking rather than
        /// someone tapping a button. A scheduled advertisement reaches
        /// only the neighbours that can hear the phone directly.
        scheduled: bool,
        response: oneshot::Sender<Result<(), MobileMeshError>>,
    },
    Beacon {
        response: oneshot::Sender<Result<(), MobileMeshError>>,
    },
    /// A response over the carriage its request arrived on.
    SendResponse {
        to: PublicKey,
        group: Option<GroupKey>,
        ack_mic: Option<[u8; 4]>,
        payload: Vec<u8>,
        response: oneshot::Sender<Result<(), MobileMeshError>>,
    },
    SignIdentityBundle {
        name: Option<String>,
        timestamp: Option<u32>,
        response: oneshot::Sender<Result<Vec<u8>, MobileMeshError>>,
    },
    RequestIdentity {
        peer: PublicKey,
        response: oneshot::Sender<Result<(), MobileMeshError>>,
    },
    DiscoverIdentities {
        role_code: Option<u8>,
        capability_bits: Option<u8>,
        /// Leading bytes of the one node's hint that should answer; two of
        /// them is a repeater hint.
        node_hint: Option<Vec<u8>>,
        /// Repeaters to steer the request through, in send order; empty for a
        /// zero-hop ask of this node's own neighbors.
        source_route: Vec<Vec<u8>>,
        response: oneshot::Sender<Result<(), MobileMeshError>>,
    },
    RequestIdentityByHint {
        conversation_address: String,
        hint: NodeHint,
        response: oneshot::Sender<Result<(), MobileMeshError>>,
    },
    PeerRepeatersPage {
        peer: PublicKey,
        cursor: Option<Vec<u8>>,
        /// An explicit path to ask down, in send order; empty for whatever
        /// route the MAC holds.
        source_route: Vec<umsh_core::RepeaterHint>,
        response: oneshot::Sender<Result<MobileMeshPeerRepeatersPageRecord, MobileMeshError>>,
    },
    SetDiscoverable {
        enabled: bool,
        name: Option<String>,
        response: oneshot::Sender<()>,
    },
    /// Already reduced to the disclosed cell; `None` stops sharing.
    SetAdvertisedLocation {
        location: Option<NodeLocation>,
        response: oneshot::Sender<()>,
    },
    SetChatDisplayName {
        name: String,
        response: oneshot::Sender<()>,
    },
    SetFloodHops {
        settings: FloodHopSettings,
        response: oneshot::Sender<()>,
    },
    AutomaticSecrecy {
        peers: BTreeSet<[u8; 32]>,
        response: oneshot::Sender<()>,
    },
    StartSecrecy {
        peer: PublicKey,
        response: oneshot::Sender<()>,
    },
    EndSecrecy {
        peer: PublicKey,
        response: oneshot::Sender<()>,
    },
    PeerRoute {
        peer: PublicKey,
        response: oneshot::Sender<MobileMeshRouteRecord>,
    },
    ClearPeerRoute {
        peer: PublicKey,
        response: oneshot::Sender<bool>,
    },
    HoldPeerRoute {
        peer: PublicKey,
        route: umsh_mac::CachedRoute,
        flood_hops: u8,
        hold_ms: u64,
        response: oneshot::Sender<bool>,
    },
    AdoptLearnedPeerRoute {
        peer: PublicKey,
        response: oneshot::Sender<bool>,
    },
    Receive(MobileMeshRxRecord),
    /// Add Peer's contact exchange. Answers whether the request was taken.
    Meet {
        request: MeetRequest,
        response: oneshot::Sender<bool>,
    },
    Shutdown,
}

/// What kind of answer a management request expects, which is what makes
/// the reply frame readable.
#[derive(Clone, Debug)]
enum ReplyShape {
    /// A `CMD_PROP_IS` for this property, or a status standing in for it.
    Property(u32),
    /// A `CMD_PROP_ARE` covering these properties, in order.
    Entries(Vec<u32>),
    /// A bare `PROP_LAST_STATUS`, which is what a save reports.
    Status,
    /// Nothing at all: a reset-class command is completed by the
    /// acknowledgment.
    Acknowledgment,
}

/// What the phone was asked to do to a device over the mesh.
enum ManagementRequest {
    /// One request frame, already encoded, and the shape of its answer.
    One { frame: Vec<u8>, shape: ReplyShape },
    /// Read a named set of properties, in as many exchanges as it takes.
    Fetch {
        property_ids: Vec<u32>,
        multi_hint: bool,
    },
}

enum ChatComposeRequest {
    /// Typed text, to a peer under a session with forward secrecy or never
    /// under one as `forward_secret` says the composer showed it, or,
    /// without, as one is held.
    Typed {
        text: String,
        forward_secret: Option<bool>,
    },
    Status {
        body: String,
    },
    Text {
        body: String,
    },
    /// A message's words sent again as a new message, under a session with
    /// forward secrecy or never under one, as the user chose.
    Again {
        body: String,
        status: bool,
        forward_secret: bool,
    },
    Edit {
        original: MobileChatOriginalRef,
        body: String,
    },
    Delete {
        original: MobileChatOriginalRef,
    },
    Reaction {
        target: MobileChatRegardingRef,
        body: String,
    },
    /// A reply, under forward secrecy as [`Self::Typed`] goes.
    Reply {
        target: MobileChatRegardingRef,
        body: String,
        forward_secret: Option<bool>,
    },
}

struct InboundFrame {
    record: MobileMeshRxRecord,
}

#[derive(Clone)]
#[allow(
    clippy::large_enum_variant,
    reason = "short-lived; crosses one channel on its way to the app"
)]
enum MobileChatWorkerEvent {
    Mutation(MobileChatMutationRecord),
    Resent(MobileChatResendRecord),
    Aliased(MobileChatAliasRecord),
    PartsRequest(MobileChatPartsRequestRecord),
    SenderResolution(MobileChatSenderResolutionRecord),
    Delivery(MobileChatDeliveryRecord),
    Repeats(MobileChatRepeatRecord),
    ArchiveLookup(MobileChatArchiveLookupRecord),
}

#[derive(Debug)]
enum BridgeRadioError {
    Closed,
    FrameTooLarge,
    /// The frame did not leave the radio: the platform refused it, its
    /// result never came, or a link-wide failure caught it first.
    NotSent,
}

/// What became of a frame handed to the platform for transmission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TransmitOutcome {
    Sent,
    /// The radio found the channel busy and did not send the frame. The
    /// MAC decides when to try again, after hearing what held the channel.
    ChannelBusy,
    /// The frame was lost, with whatever was queued behind it.
    Failed,
}

struct BridgeTransmitCompletions {
    next_id: AtomicU64,
    failure_generation: AtomicU64,
    /// A link-wide failure was declared and the worker has not yet handled
    /// it. While set, no new transmission may reach the platform: the MAC's
    /// in-progress drain loop would otherwise keep dispatching the frames
    /// queued behind the one the failure caught mid-flight, because each
    /// later `transmit` call samples the generation only after the bump.
    /// The worker clears the flag when it cancels the affected tickets.
    poisoned: AtomicBool,
    /// A failure waits for the worker to cancel its tickets. A flag and a
    /// wakeup rather than a queued command, so a full command queue can
    /// never lose one and leave the bridge poisoned for good.
    failure_requested: AtomicBool,
    failure: tokio::sync::Notify,
    pending: Mutex<BTreeMap<u64, oneshot::Sender<TransmitOutcome>>>,
    /// How long a transmit waits for its completion before failing it;
    /// [`TRANSMIT_COMPLETION_TIMEOUT`] outside tests.
    timeout: Option<Duration>,
}

impl BridgeTransmitCompletions {
    fn new(timeout: Option<Duration>) -> Self {
        Self {
            next_id: AtomicU64::new(1),
            failure_generation: AtomicU64::new(0),
            poisoned: AtomicBool::new(false),
            failure_requested: AtomicBool::new(false),
            failure: tokio::sync::Notify::new(),
            pending: Mutex::new(BTreeMap::new()),
            timeout,
        }
    }

    fn generation(&self) -> u64 {
        self.failure_generation.load(Ordering::SeqCst)
    }

    fn allocate(
        &self,
        generation: u64,
        completion: oneshot::Sender<TransmitOutcome>,
    ) -> Result<Option<u64>, BridgeRadioError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed).max(1);
        let mut pending = self.pending.lock().map_err(|_| BridgeRadioError::Closed)?;
        if self.poisoned.load(Ordering::SeqCst)
            || generation != self.failure_generation.load(Ordering::SeqCst)
        {
            return Ok(None);
        }
        pending.insert(id, completion);
        Ok(Some(id))
    }

    /// Declare a link-wide failure: refuse new platform dispatches until the
    /// worker has cancelled what the failure covers.
    fn poison(&self) {
        self.poisoned.store(true, Ordering::SeqCst);
        self.failure_generation.fetch_add(1, Ordering::SeqCst);
        self.failure_requested.store(true, Ordering::SeqCst);
        self.failure.notify_one();
    }

    /// Wait until a failure has been declared, and take it.
    async fn failure_declared(&self) {
        loop {
            if self.failure_requested.swap(false, Ordering::SeqCst) {
                return;
            }
            self.failure.notified().await;
        }
    }

    /// [`poison`](Self::poison), but only while frame `id` still waits for
    /// its result. A failure reported for a frame already retired—its wait
    /// timed out first—belongs to no frame now in flight, and must not fail
    /// the batch that is.
    fn poison_if_pending(&self, id: u64) -> bool {
        let Ok(pending) = self.pending.lock() else {
            return false;
        };
        if !pending.contains_key(&id) {
            return false;
        }
        self.poison();
        true
    }

    fn clear_poison(&self) {
        self.poisoned.store(false, Ordering::SeqCst);
    }

    fn complete(&self, id: u64, outcome: TransmitOutcome) -> bool {
        self.pending
            .lock()
            .ok()
            .and_then(|mut pending| pending.remove(&id))
            .is_some_and(|completion| completion.send(outcome).is_ok())
    }

    fn fail_all(&self) {
        self.failure_generation.fetch_add(1, Ordering::SeqCst);
        let completions = self
            .pending
            .lock()
            .map(|mut pending| core::mem::take(&mut *pending))
            .unwrap_or_default();
        for completion in completions.into_values() {
            let _ = completion.send(TransmitOutcome::Failed);
        }
    }
}

/// How long a transmit waits for the platform to report the frame's
/// radio result. The platform's own ULCP exchange gives up well before
/// this; past it, the report is not coming—a lost completion, a stalled
/// bridge—and holding the wait would wedge the MAC behind one frame.
pub(crate) const TRANSMIT_COMPLETION_TIMEOUT: Duration = Duration::from_secs(35);

struct BridgeRadio {
    inbound: mpsc::Receiver<InboundFrame>,
    outbound: NotifyingSender<MobileMeshOutboundFrameRecord>,
    completions: Arc<BridgeTransmitCompletions>,
    /// The longest frame's airtime at the radio's settings, in ms, once
    /// the platform reports it; 0 until then.
    frame_ms: Arc<AtomicU32>,
}

impl Radio for BridgeRadio {
    type Error = BridgeRadioError;

    async fn transmit(
        &mut self,
        data: &[u8],
        options: TxOptions,
    ) -> Result<(), TxError<Self::Error>> {
        if data.len() > MAX_FRAME_SIZE {
            return Err(TxError::Io(BridgeRadioError::FrameTooLarge));
        }
        // The MAC skips CAD only for an immediate reply before its deadline
        // (UEP-0012 § Immediate Acknowledgment), which is on the radio's
        // reception clock, so the radio judges it; every other policy asks
        // the device to listen before talking.
        let (nocca, nocca_until) = match options.cad {
            CadPolicy::Skip => (true, None),
            CadPolicy::SkipUntil { deadline_ms } => (true, Some(deadline_ms as u32)),
            CadPolicy::Gate | CadPolicy::RetryFor { .. } => (false, None),
        };
        let (completion_tx, completion_rx) = oneshot::channel();
        let generation = self.completions.generation();
        let Some(id) = self
            .completions
            .allocate(generation, completion_tx)
            .map_err(TxError::Io)?
        else {
            // A link-wide failure raced this send before it reached the
            // platform.
            return Err(TxError::Io(BridgeRadioError::NotSent));
        };
        match self.outbound.send(MobileMeshOutboundFrameRecord {
            id,
            data: data.to_vec(),
            nocca,
            nocca_until,
            power_dbm: options.power_dbm,
        }) {
            Ok(()) => {}
            // The platform has stopped taking frames: this one fails as a
            // rejected frame would, and so does the batch behind it.
            Err(std_mpsc::TrySendError::Full(_)) => {
                self.completions.poison();
                let _ = self.completions.complete(id, TransmitOutcome::Failed);
                return Err(TxError::Io(BridgeRadioError::NotSent));
            }
            Err(std_mpsc::TrySendError::Disconnected(_)) => {
                let _ = self.completions.complete(id, TransmitOutcome::Failed);
                return Err(TxError::Io(BridgeRadioError::Closed));
            }
        }

        // Awaiting here is deliberate: Radio::transmit completes only after
        // the frame has actually left the radio PHY. Returning at
        // bridge-queue acceptance starts MAC ACK timers too early and causes
        // fragmented sends to retransmit frames that are still waiting in
        // the device queue. This is an async wait, not a thread block, so
        // the worker keeps servicing commands and timers while the frame is
        // in flight; the MAC itself stays serialized behind its own borrow.
        let completion = match self.completions.timeout {
            Some(limit) => tokio::time::timeout(limit, completion_rx).await,
            None => Ok(completion_rx.await),
        };
        match completion {
            Ok(Ok(TransmitOutcome::Sent)) => Ok(()),
            Ok(Ok(TransmitOutcome::ChannelBusy)) => Err(TxError::CadTimeout),
            // The public completion API poisons the bridge, which fails the
            // frames queued behind this one, before releasing this wait.
            // This frame never aired, and the MAC drops it as such: a frame
            // reported sent here would read as sent wherever no
            // acknowledgment follows to say otherwise.
            Ok(Ok(TransmitOutcome::Failed)) => Err(TxError::Io(BridgeRadioError::NotSent)),
            Ok(Err(_)) => Err(TxError::Io(BridgeRadioError::Closed)),
            // No report: treat it exactly as a rejected frame, the way
            // complete_outbound_frame does—poison, which suppresses the
            // frames queued behind this one and asks the worker to cancel
            // them, then retire the ticket. A report that arrives later
            // finds no ticket and is ignored.
            Err(_elapsed) => {
                self.completions.poison();
                let _ = self.completions.complete(id, TransmitOutcome::Failed);
                Err(TxError::Io(BridgeRadioError::NotSent))
            }
        }
    }

    fn poll_receive(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<Result<RxInfo, Self::Error>> {
        match self.inbound.poll_recv(cx) {
            Poll::Ready(Some(frame)) => {
                if frame.record.data.len() > buf.len() {
                    return Poll::Ready(Err(BridgeRadioError::FrameTooLarge));
                }
                let len = frame.record.data.len();
                buf[..len].copy_from_slice(&frame.record.data);
                Poll::Ready(Ok(RxInfo {
                    len,
                    rssi: frame.record.rssi_dbm.unwrap_or(0),
                    snr: Snr::from_centibels(frame.record.snr_cb.unwrap_or(0)),
                    lqi: frame.record.lqi.and_then(core::num::NonZeroU8::new),
                    // A reception the device could not measure—one from a
                    // LAN bearer, say—was not heard off the air here, and
                    // earns no immediate acknowledgment.
                    origin: if frame.record.snr_cb.is_none() {
                        RxOrigin::Backhaul
                    } else {
                        RxOrigin::Air
                    },
                    buffered: frame.record.was_buffered.then_some(RxBuffered {
                        age_s: frame.record.age_seconds,
                        acked: frame.record.was_acknowledged,
                    }),
                    // The radio's clock is its reception clock, as wide as
                    // `RX_END` carries it.
                    rx_end_ms: frame.record.rx_end_ms.map(u64::from),
                }))
            }
            Poll::Ready(None) => Poll::Ready(Err(BridgeRadioError::Closed)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn max_frame_size(&self) -> usize {
        MAX_FRAME_SIZE
    }
    fn t_frame_ms(&self) -> u32 {
        match self.frame_ms.load(Ordering::Relaxed) {
            0 => DEFAULT_FRAME_TIME_MS,
            ms => ms,
        }
    }
}

#[derive(Clone)]
struct SharedCounterStore(Arc<MobileCounterStore>);

impl CounterStore for SharedCounterStore {
    type Error = crate::CounterStoreError;

    async fn load(&self, context: &[u8]) -> Result<u32, Self::Error> {
        CounterStore::load(self.0.as_ref(), context).await
    }

    // The store's own thread commits, in the order asked: a commit whose
    // wake cycle the worker dropped mid-await still lands before any newer
    // one, so it can never lower the stored boundary.
    async fn store(&self, context: &[u8], value: u32) -> Result<(), Self::Error> {
        CounterStore::store(self.0.as_ref(), context, value).await
    }

    async fn flush(&self) -> Result<(), Self::Error> {
        CounterStore::flush(self.0.as_ref()).await
    }
}

#[derive(Clone, Default)]
struct MemoryKeyValueStore(Arc<Mutex<BTreeMap<Vec<u8>, Vec<u8>>>>);

impl KeyValueStore for MemoryKeyValueStore {
    type Error = MobileMeshError;

    async fn load(&self, key: &[u8], out: &mut [u8]) -> Result<Option<usize>, Self::Error> {
        let values = self
            .0
            .lock()
            .map_err(|_| MobileMeshError::SessionUnavailable)?;
        let Some(value) = values.get(key) else {
            return Ok(None);
        };
        if value.len() > out.len() {
            return Err(MobileMeshError::SessionUnavailable);
        }
        out[..value.len()].copy_from_slice(value);
        Ok(Some(value.len()))
    }

    async fn store(&self, key: &[u8], value: &[u8]) -> Result<(), Self::Error> {
        self.0
            .lock()
            .map_err(|_| MobileMeshError::SessionUnavailable)?
            .insert(key.to_vec(), value.to_vec());
        Ok(())
    }

    async fn delete(&self, key: &[u8]) -> Result<(), Self::Error> {
        self.0
            .lock()
            .map_err(|_| MobileMeshError::SessionUnavailable)?
            .remove(key);
        Ok(())
    }
}

/// MAC clock backed by tokio's time source. Using `tokio::time::Instant`
/// (rather than `std::time::Instant`) means a runtime started with paused
/// time drives this clock too, so every MAC deadline can be fast-forwarded
/// deterministically in tests.
#[derive(Clone)]
struct MobileClock {
    origin: tokio::time::Instant,
    sleep: Rc<RefCell<Option<Pin<Box<tokio::time::Sleep>>>>>,
}

impl MobileClock {
    fn new() -> Self {
        Self {
            origin: tokio::time::Instant::now(),
            sleep: Rc::new(RefCell::new(None)),
        }
    }
}

impl Clock for MobileClock {
    fn now_ms(&self) -> u64 {
        self.origin.elapsed().as_millis() as u64
    }

    fn poll_delay_until(&self, cx: &mut Context<'_>, deadline_ms: u64) -> Poll<()> {
        let deadline = self.origin + Duration::from_millis(deadline_ms);
        if tokio::time::Instant::now() >= deadline {
            return Poll::Ready(());
        }
        let mut slot = self.sleep.borrow_mut();
        let sleep = slot.get_or_insert_with(|| Box::pin(tokio::time::sleep_until(deadline)));
        sleep.as_mut().reset(deadline);
        sleep.as_mut().poll(cx)
    }
}

#[derive(Clone, Copy, Default)]
struct MobileDelay;

impl DelayNs for MobileDelay {
    async fn delay_ns(&mut self, ns: u32) {
        tokio::time::sleep(Duration::from_nanos(u64::from(ns))).await;
    }
}

struct MobilePlatform(PhantomData<()>);

impl umsh_mac::Platform for MobilePlatform {
    type Identity = SoftwareIdentity;
    type Aes = SoftwareAes;
    type Sha = SoftwareSha256;
    type Radio = BridgeRadio;
    type Delay = MobileDelay;
    type Clock = MobileClock;
    type Rng = rand::rngs::ThreadRng;
    type CounterStore = SharedCounterStore;
    type KeyValueStore = MemoryKeyValueStore;
}

/// How many sessions with forward secrecy the phone holds at once.
const MOBILE_PFS_SESSIONS: usize = 8;

/// Identity slots of the phone's in-memory MAC: its own identity, one per
/// session with forward secrecy, and two for Meet (the open session, and
/// one closed and still finishing its last frames).
const MOBILE_MAC_IDENTITIES: usize = 1 + MOBILE_PFS_SESSIONS + 2;

/// Peer capacity of the phone's in-memory MAC. The embedded default (16) is
/// sized for microcontroller RAM; the app registers a peer per conversation
/// plus every checkpointed stream, which can plausibly exceed it, and phone
/// RAM is not the constraint.
const MOBILE_MAC_PEERS: usize = 64;

/// Group capacity of the phone's in-memory MAC. The embedded default of 8
/// is sized for microcontroller RAM and already spends two slots on the
/// Public and `EMERGENCY` groups; per-group replay state is a few hundred
/// bytes, which phone RAM does not need to ration.
const MOBILE_MAC_GROUPS: usize = 32;

/// How many peers may have a manual path held at once. A person sets each
/// one by hand, so this is far more than will be used.
const MOBILE_MAC_ROUTE_HOLDS: usize = 32;

type MobileMac = Mac<
    MobilePlatform,
    MOBILE_MAC_IDENTITIES,
    MOBILE_MAC_PEERS,
    MOBILE_MAC_GROUPS,
    { umsh_mac::DEFAULT_ACKS },
    { umsh_mac::DEFAULT_TX },
    { umsh_mac::DEFAULT_FRAME },
    { umsh_mac::DEFAULT_DUP },
    MOBILE_MAC_ROUTE_HOLDS,
>;
const MOBILE_CHAT_TRANSMIT_WINDOW: usize = 8;

/// Long-lived Rust protocol engine used by the mobile app.
///
/// `ping` is the only ping operation exposed to Swift. The existing Rust node
/// layer owns the acknowledged No-Op it sends, the matching of its ack, and
/// its timeout.
#[derive(uniffi::Object)]
pub struct MobileMeshSession {
    /// This phone's node public key. Held here rather than asked of the
    /// worker: it never changes for the life of a session, and it is what
    /// a device has to list before this phone may manage it.
    local_key: PublicKey,
    commands: mpsc::Sender<WorkerCommand>,
    outbound: Mutex<std_mpsc::Receiver<MobileMeshOutboundFrameRecord>>,
    /// Whether a radio driver takes the outbound frames instead of
    /// `poll_update`.
    outbound_route: Arc<OutboundRoute>,
    transmit_completions: Arc<BridgeTransmitCompletions>,
    events: Mutex<std_mpsc::Receiver<MobileMeshPingEventRecord>>,
    management: Mutex<std_mpsc::Receiver<MobileMeshManagementEventRecord>>,
    advertisements: Mutex<std_mpsc::Receiver<MobileMeshAdvertisementRecord>>,
    peer_heard: Arc<HeardSlot>,
    local_hints: Arc<Slot<Vec<Vec<u8>>>>,
    forward_secret_conversations: Arc<Slot<SecrecyReport>>,
    meet_states: Arc<Slot<MobileMeetStateRecord>>,
    /// The longest frame's airtime at the radio's settings, in ms; 0 until
    /// the platform reports it.
    frame_ms: Arc<AtomicU32>,
    /// Chat effects, waiting for the chat store.
    chat_events: Mutex<std_mpsc::Receiver<MobileChatWorkerEvent>>,
    /// Told whenever the worker reports a chat effect.
    chat_ready: Arc<Notify>,
    /// Set once a store is attached, which takes the chat effects from
    /// then on.
    chat_store: OnceLock<ChatStore>,
    /// What stored chat effects changed since the last poll.
    chat_changes: Mutex<Option<MobileChatChangesRecord>>,
    /// The key digest of each registered group, by the address of its
    /// chat: how a stored group row is found from traffic.
    group_digests: Mutex<HashMap<String, String>>,
    dropped: Arc<Dropped>,
    next_operation_id: Mutex<u64>,
    wake: Arc<WakeSignal>,
    /// Set while an app core holds the session: the wake and the updates
    /// are the core's, so `set_wake_listener`, `clear_wake_listener`, and
    /// `poll_update` do nothing.
    held: AtomicBool,
    /// Answered once the worker's thread has ended, its runtime gone.
    worker_exit: Mutex<Option<oneshot::Receiver<()>>>,
}

impl MobileMeshSession {
    /// [`complete_outbound_frame`](Self::complete_outbound_frame), telling a
    /// busy channel from a lost frame.
    pub(crate) fn finish_outbound_frame(
        &self,
        frame_id: u64,
        outcome: TransmitOutcome,
    ) -> Result<(), MobileMeshError> {
        if outcome == TransmitOutcome::Failed {
            // A rejected frame fails the whole outbound batch. Poison before
            // releasing this frame's wait so the MAC drain cannot dispatch
            // the frames queued behind it (see fail_outbound_transmissions).
            if self.commands.is_closed() || !self.transmit_completions.poison_if_pending(frame_id) {
                return Err(MobileMeshError::SessionUnavailable);
            }
        }
        self.transmit_completions
            .complete(frame_id, outcome)
            .then_some(())
            .ok_or(MobileMeshError::SessionUnavailable)
    }

    /// Ask for the missing parts of `partial`, a stored message that came
    /// in part. Returns the facade session and handle the message goes by
    /// from now on, or `None` when nothing could be asked.
    pub(crate) async fn request_chat_parts(
        &self,
        partial: MobileChatPartial,
    ) -> Result<Option<(u64, u32)>, MobileMeshError> {
        let (response, result) = oneshot::channel();
        self.commands
            .send(WorkerCommand::RequestChatParts {
                partial: Box::new(partial),
                response,
            })
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)?;
        result
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)
    }

    /// Name the senders this phone's identity accepts, by address, and
    /// whether it refuses the rest. While it refuses, their
    /// acknowledgment-requested frames are declined unacknowledged and
    /// their text is dropped; either way their conversations get only a
    /// capped share of the chat engine. In effect for the next frame
    /// heard. An address that does not parse names nobody.
    pub(crate) fn set_sender_policy(&self, refuse_strangers: bool, accepted: &[String]) {
        let accepted = accepted
            .iter()
            .filter_map(|address| decode_peer(address).ok())
            .map(|key| key.0)
            .collect();
        SENDERS.set(&self.local_key, refuse_strangers, accepted);
    }

    /// Name the peers with Automatic PFS on: each direct message to them
    /// goes under a session with forward secrecy unless the composer says
    /// otherwise. An address that does not parse names nobody.
    pub(crate) async fn set_automatic_secrecy(
        &self,
        peers: &[String],
    ) -> Result<(), MobileMeshError> {
        let peers = peers
            .iter()
            .filter_map(|address| decode_peer(address).ok())
            .map(|key| key.0)
            .collect();
        self.worker(|response| WorkerCommand::AutomaticSecrecy { peers, response })
            .await
    }

    /// Ask `address` for a session with forward secrecy, unless one is held
    /// or asked for. How it goes arrives as `pfs_sessions`.
    pub(crate) async fn start_secrecy(&self, address: &str) -> Result<(), MobileMeshError> {
        let peer = decode_peer(address).map_err(|_| MobileMeshError::InvalidPeer)?;
        self.worker(|response| WorkerCommand::StartSecrecy { peer, response })
            .await
    }

    /// End the session with forward secrecy with `address`, or the request
    /// for one. What waits on it fails, undelivered.
    pub(crate) async fn end_secrecy(&self, address: &str) -> Result<(), MobileMeshError> {
        let peer = decode_peer(address).map_err(|_| MobileMeshError::InvalidPeer)?;
        self.worker(|response| WorkerCommand::EndSecrecy { peer, response })
            .await
    }

    /// Send the worker the command `command` makes, and wait for its
    /// answer.
    async fn worker(
        &self,
        command: impl FnOnce(oneshot::Sender<()>) -> WorkerCommand,
    ) -> Result<(), MobileMeshError> {
        let (response, result) = oneshot::channel();
        self.commands
            .send(command(response))
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)?;
        result
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)
    }
}

#[uniffi::export]
impl MobileMeshSession {
    /// Start a session and its worker. A named constructor because it is
    /// async: Kotlin cannot have an async primary constructor, so UniFFI
    /// generates this as a suspend function on the companion object.
    #[uniffi::constructor]
    pub async fn start(
        identity: Arc<MobileIdentity>,
        counter_store: Arc<MobileCounterStore>,
    ) -> Result<Arc<Self>, MobileMeshError> {
        Self::build(
            NodeOptions::default(),
            identity,
            counter_store,
            false,
            Some(TRANSMIT_COMPLETION_TIMEOUT),
        )
        .await
    }

    /// Send one traced ping to `peer`, whose acknowledgment is the answer.
    /// Without a `path` it pings the usual way, with a Route Report Request
    /// that asks the peer how the ping went out; with one it sends a No-Op
    /// down exactly that path, to test it without installing it.
    ///
    /// The ping ends with `Reply` when it is acknowledged and `TimedOut`
    /// when the MAC gives up on it, which is after its retries and its
    /// Route Retry have run. A new ping to a peer cancels the one still
    /// waiting on it, which ends with `Canceled`.
    pub fn ping(
        &self,
        peer_address: String,
        path: Option<MobileMeshExplicitPath>,
    ) -> Result<u64, MobileMeshError> {
        let peer = decode_peer(&peer_address).map_err(|_| MobileMeshError::InvalidPeer)?;
        let path = path
            .as_ref()
            .map(MobileMeshExplicitPath::checked)
            .transpose()?;
        let operation_id = self.next_operation_id()?;
        self.commands
            .try_send(WorkerCommand::Ping {
                operation_id,
                peer,
                path,
            })
            .map_err(command_refused)?;
        Ok(operation_id)
    }

    /// This phone's own node public key, which is what a device lists in
    /// `PROP_DEV_ADMINS` to let this phone manage it over the mesh.
    ///
    /// Handing this to a radio the phone is attached to—
    /// `MobileUlcpSession::insert_device_admin`—is the whole of making
    /// this phone an administrator of that radio. Nothing else is
    /// exchanged: the session both ends derive comes from their two
    /// identities.
    pub fn node_public_key(&self) -> Vec<u8> {
        self.local_key.0.to_vec()
    }

    /// Read one property from a device across the mesh.
    ///
    /// Every `begin_management_*` call returns immediately with an
    /// operation identifier, and reports through `poll_update`—the same
    /// shape as `ping`, because it is the same kind of thing: a
    /// round-trip over a network that promises nothing. Each device has
    /// one operation on the air at a time and the rest wait their turn
    /// behind it; operations on different devices run side by side.
    pub fn begin_management_get(
        &self,
        peer_address: String,
        property_id: u32,
    ) -> Result<u64, MobileMeshError> {
        let frame = encode_management(|buf| frame::prop_get(buf, 0, property_id))?;
        self.begin_management(
            peer_address,
            ManagementRequest::One {
                frame,
                shape: ReplyShape::Property(property_id),
            },
        )
    }

    /// Write one property on a device across the mesh.
    ///
    /// The answer echoes what the property is now worth, which is what the
    /// device kept rather than what was sent. The change is live and
    /// unsaved; `begin_management_save` is what makes it survive a reboot.
    pub fn begin_management_set(
        &self,
        peer_address: String,
        property_id: u32,
        value: Vec<u8>,
    ) -> Result<u64, MobileMeshError> {
        let frame = encode_management(|buf| frame::prop_set(buf, 0, property_id, &value))?;
        self.begin_management(
            peer_address,
            ManagementRequest::One {
                frame,
                shape: ReplyShape::Property(property_id),
            },
        )
    }

    /// Add one item to a multiple-value property on a device across the
    /// mesh—a peer key, an administrator key, a group key.
    pub fn begin_management_insert(
        &self,
        peer_address: String,
        property_id: u32,
        item: Vec<u8>,
    ) -> Result<u64, MobileMeshError> {
        let frame = encode_management(|buf| frame::prop_insert(buf, 0, property_id, &item))?;
        self.begin_management(
            peer_address,
            ManagementRequest::One {
                frame,
                shape: ReplyShape::Property(property_id),
            },
        )
    }

    /// Take one item out of a multiple-value property on a device across
    /// the mesh.
    pub fn begin_management_remove(
        &self,
        peer_address: String,
        property_id: u32,
        selector: Vec<u8>,
    ) -> Result<u64, MobileMeshError> {
        let frame = encode_management(|buf| frame::prop_remove(buf, 0, property_id, &selector))?;
        self.begin_management(
            peer_address,
            ManagementRequest::One {
                frame,
                shape: ReplyShape::Property(property_id),
            },
        )
    }

    /// Let one more node manage this device over the mesh, by adding its
    /// public key to `PROP_DEV_ADMINS`.
    ///
    /// Named rather than left to [`Self::begin_management_insert`] for the
    /// same reason `MobileUlcpSession::insert_device_admin` is: this is a
    /// decision about who may configure a node, and a caller should not
    /// have to name the property—or be able to reach a different one by
    /// naming it wrong. The device holds it live until a save.
    pub fn begin_management_insert_admin(
        &self,
        peer_address: String,
        public_key: Vec<u8>,
    ) -> Result<u64, MobileMeshError> {
        if public_key.len() != items::PUBLIC_KEY_LEN {
            return Err(MobileMeshError::InvalidRequest);
        }
        self.begin_management_insert(peer_address, prop::DEV_ADMINS, public_key)
    }

    /// Take a node's authority to manage this device away again.
    ///
    /// A device that removes the administrator it is answering keeps
    /// answering this exchange—the reply is already authorized—and
    /// refuses the next one.
    pub fn begin_management_remove_admin(
        &self,
        peer_address: String,
        public_key: Vec<u8>,
    ) -> Result<u64, MobileMeshError> {
        if public_key.len() != items::PUBLIC_KEY_LEN {
            return Err(MobileMeshError::InvalidRequest);
        }
        self.begin_management_remove(peer_address, prop::DEV_ADMINS, public_key)
    }

    /// Store one more peer public key on a device's identity
    /// (`PROP_DEV_PEERS`), so it can hold a secure session with that node
    /// on its own.
    ///
    /// Named for the same reason the administrator pair is: the caller is
    /// deciding who a device talks to, not writing to a numbered property.
    /// Live until a save.
    pub fn begin_management_insert_peer(
        &self,
        peer_address: String,
        public_key: Vec<u8>,
    ) -> Result<u64, MobileMeshError> {
        if public_key.len() != items::PUBLIC_KEY_LEN {
            return Err(MobileMeshError::InvalidRequest);
        }
        self.begin_management_insert(peer_address, prop::DEV_PEERS, public_key)
    }

    /// Drop a peer public key from a device's identity.
    pub fn begin_management_remove_peer(
        &self,
        peer_address: String,
        public_key: Vec<u8>,
    ) -> Result<u64, MobileMeshError> {
        if public_key.len() != items::PUBLIC_KEY_LEN {
            return Err(MobileMeshError::InvalidRequest);
        }
        self.begin_management_remove(peer_address, prop::DEV_PEERS, public_key)
    }

    /// Tell a device to make itself conspicuous, or to stop
    /// (`PROP_ALERT`).
    ///
    /// Live state, never saved: an alert is a thing happening now, and one
    /// restored at boot would be a device that woke up beeping. The device
    /// ends it on its own deadline as well, so a search that outlasts that
    /// is kept alive by asking again—the same contract as the local link,
    /// with the round trip of the mesh in front of it.
    pub fn begin_management_set_alert(
        &self,
        peer_address: String,
        state: crate::ulcp::UlcpAlertState,
    ) -> Result<u64, MobileMeshError> {
        let value = crate::ulcp::encode_alert_state(state).map_err(|_| {
            // The encoding is total over the enum; a failure here would be
            // a bug in this crate rather than anything the caller did.
            MobileMeshError::InvalidRequest
        })?;
        self.begin_management_set(peer_address, prop::ALERT, value)
    }

    /// Read several properties in one exchange.
    ///
    /// A device answers as many as fit and stops; the answers that arrive
    /// are the ones it sent, and the rest are simply absent. Requires
    /// `CAP_CMD_MULTI` on the device—one that lacks it refuses the whole
    /// request rather than answering part of it.
    pub fn begin_management_get_many(
        &self,
        peer_address: String,
        property_ids: Vec<u32>,
    ) -> Result<u64, MobileMeshError> {
        if property_ids.is_empty() {
            return Err(MobileMeshError::InvalidRequest);
        }
        let frame = encode_management(|buf| frame::prop_multi_get(buf, 0, &property_ids))?;
        self.begin_management(
            peer_address,
            ManagementRequest::One {
                frame,
                shape: ReplyShape::Entries(property_ids),
            },
        )
    }

    /// Write several properties in one exchange, in order.
    ///
    /// A device applies them until the next answer would not fit and stops
    /// there, so a short answer means the remainder was never attempted.
    /// Each position echoes what that property is now worth.
    pub fn begin_management_set_many(
        &self,
        peer_address: String,
        writes: Vec<MobileMeshPropertyWriteRecord>,
    ) -> Result<u64, MobileMeshError> {
        if writes.is_empty() {
            return Err(MobileMeshError::InvalidRequest);
        }
        let property_ids: Vec<u32> = writes.iter().map(|write| write.property_id).collect();
        let entries: Vec<(u32, &[u8])> = writes
            .iter()
            .map(|write| (write.property_id, write.value.as_slice()))
            .collect();
        let frame = encode_management(|buf| frame::prop_multi_set(buf, 0, &entries))?;
        self.begin_management(
            peer_address,
            ManagementRequest::One {
                frame,
                shape: ReplyShape::Entries(property_ids),
            },
        )
    }

    /// Persist a device's live configuration across the mesh.
    pub fn begin_management_save(&self, peer_address: String) -> Result<u64, MobileMeshError> {
        let frame = encode_management(|buf| frame::save(buf, 0))?;
        self.begin_management(
            peer_address,
            ManagementRequest::One {
                frame,
                shape: ReplyShape::Status,
            },
        )
    }

    /// Enter DFU across the mesh, requiring the device's status response.
    pub fn begin_management_dfu(
        &self,
        peer_address: String,
        mode: crate::ulcp::UlcpDfuMode,
    ) -> Result<u64, MobileMeshError> {
        let frame = encode_management(|buf| frame::dfu(buf, 0, Some(mode.into())))?;
        self.begin_management(
            peer_address,
            ManagementRequest::One {
                frame,
                shape: ReplyShape::Status,
            },
        )
    }

    /// Reset a device across the mesh.
    ///
    /// A device answers a reset with nothing—it is busy doing what was
    /// asked—so the operation ends `Acknowledged` on the MAC
    /// acknowledgment. `Restore` on a device holding no snapshot resets
    /// nothing and answers like any other command, which arrives as an
    /// ordinary `Replied` status.
    pub fn begin_management_reset(
        &self,
        peer_address: String,
        scope: MobileMeshResetScope,
    ) -> Result<u64, MobileMeshError> {
        let frame = encode_management(|buf| match scope {
            MobileMeshResetScope::Protocol => frame::reset(buf, 0),
            MobileMeshResetScope::Restore => frame::restore(buf, 0),
            MobileMeshResetScope::Reboot => frame::reboot(buf, 0),
            MobileMeshResetScope::Factory => frame::factory_reset(buf, 0),
        })?;
        self.begin_management(
            peer_address,
            ManagementRequest::One {
                frame,
                shape: ReplyShape::Acknowledgment,
            },
        )
    }

    /// Ask a device across the mesh to announce itself now
    /// (`CMD_ANNOUNCE`).
    ///
    /// The device answers once the announcement is queued for
    /// transmission; nothing about it is configuration, so nothing is
    /// saved afterwards.
    pub fn begin_management_announce(
        &self,
        peer_address: String,
        request: MobileAnnouncementRecord,
    ) -> Result<u64, MobileMeshError> {
        let announcement = request
            .to_announcement()
            .map_err(|_| MobileMeshError::InvalidRequest)?;
        let frame = encode_management(|buf| frame::announce(buf, 0, &announcement))?;
        self.begin_management(
            peer_address,
            ManagementRequest::One {
                frame,
                shape: ReplyShape::Status,
            },
        )
    }

    /// Read a named set of properties across the mesh.
    ///
    /// The caller names what it wants, in as many exchanges as the
    /// answers need—a screenful of settings is normally one. Every
    /// property comes back answered, refusals included, so a caller can
    /// tell "the device would not say" from "nobody asked".
    ///
    /// `multi_hint` says whether to open with a batched request. A device
    /// that declines one is asked again a property at a time, so the hint
    /// costs a round trip when wrong rather than an answer. Pass what
    /// `CAP_CMD_MULTI` last said, or true before anything has.
    ///
    /// Every exchange is airtime over a link that may be several hops
    /// deep. Ask for what a screen needs and no more.
    pub fn begin_management_fetch(
        &self,
        peer_address: String,
        property_ids: Vec<u32>,
        multi_hint: bool,
    ) -> Result<u64, MobileMeshError> {
        self.begin_management(
            peer_address,
            ManagementRequest::Fetch {
                property_ids,
                multi_hint,
            },
        )
    }

    /// Stop a management operation, on the air or waiting its turn.
    ///
    /// The MAC stops retrying the request, and the operation ends with
    /// `Canceled`. A device that already has the request may still act on
    /// it: canceling ends the waiting, not what was sent. Canceling one
    /// that has already ended does nothing.
    pub fn cancel_management(&self, operation_id: u64) -> Result<(), MobileMeshError> {
        self.commands
            .try_send(WorkerCommand::CancelManagement { operation_id })
            .map_err(command_refused)
    }

    /// Broadcast a signed node-identity advertisement describing this phone.
    ///
    /// The bundle always carries the standalone EdDSA signature because a
    /// broadcast frame has no MIC to authenticate it.
    pub async fn advertise_identity(
        &self,
        name: Option<String>,
        timestamp: Option<u32>,
    ) -> Result<(), MobileMeshError> {
        self.send_advertisement(name, timestamp, false).await
    }

    /// The same advertisement, sent because the phone's own interval came
    /// round rather than because someone asked for it.
    ///
    /// Reaches only direct neighbours. A repeated statement of who this
    /// phone is does not need to cross the mesh every time; introducing
    /// it, which is what the manual send does, is the case that does.
    pub async fn advertise_identity_scheduled(
        &self,
        name: Option<String>,
        timestamp: Option<u32>,
    ) -> Result<(), MobileMeshError> {
        self.send_advertisement(name, timestamp, true).await
    }

    async fn send_advertisement(
        &self,
        name: Option<String>,
        timestamp: Option<u32>,
        scheduled: bool,
    ) -> Result<(), MobileMeshError> {
        let (response, result) = oneshot::channel();
        self.commands
            .send(WorkerCommand::Advertise {
                name,
                timestamp,
                scheduled,
                response,
            })
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)?;
        result
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)?
    }

    /// Broadcast an empty beacon: no payload, so what it publishes is the
    /// path back to this phone rather than who this phone is. Costs a
    /// fraction of an advertisement.
    pub async fn send_beacon(&self) -> Result<(), MobileMeshError> {
        let (response, result) = oneshot::channel();
        self.commands
            .send(WorkerCommand::Beacon { response })
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)?;
        result
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)?
    }

    /// Solicit a specific peer's current node identity by sending a targeted
    /// MAC Identity Request (command 1). This resolves once the request has
    /// been handed to the transport; the peer's identity response arrives
    /// later as a `NodeIdentity` advertisement on the normal receive path
    /// (surfaced through `poll_update`'s advertisement events).
    pub async fn request_identity(&self, peer_address: String) -> Result<(), MobileMeshError> {
        let peer = decode_peer(&peer_address).map_err(|_| MobileMeshError::InvalidPeer)?;
        let (response, result) = oneshot::channel();
        self.commands
            .send(WorkerCommand::RequestIdentity { peer, response })
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)?;
        result
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)?
    }

    /// Solicit identities with one broadcast MAC Identity Request, either
    /// from this node's own neighbors or from a remote vantage point.
    ///
    /// With an empty `source_route` the request goes out as a direct
    /// broadcast with no flood budget, so repeaters never carry it—the
    /// blast radius is exactly the nodes in radio range. Given a route, the
    /// request is steered along it instead: each repeater consumes its hint,
    /// so the request arrives with an empty Route option in the neighborhood
    /// the route ends at, and the nodes *there* are the ones that answer. A
    /// steered request also carries a trace route, which is what gives the
    /// answering strangers a path back—without it their replies would have
    /// no route and no flood budget, and would die on their own transmitter.
    ///
    /// Either way it carries this phone's full source address, so a matching
    /// node can reply with a targeted unicast without any prior contact;
    /// replies arrive as ordinary `NodeIdentity` advertisements on the
    /// receive path. `role_code` and `capability_bits` narrow which nodes
    /// respond (AND-combined when both are given); `None` for all three
    /// filters asks every node the request reaches.
    ///
    /// `node_hint` narrows the ask to one node by the leading bytes of its
    /// node hint. Two bytes is a repeater hint, which is all a route reveals
    /// about the hops it crosses: pair it with a route ending at the hop
    /// *before* the one in question, since a repeater consumes its own hint
    /// only when forwarding and drops a request that still names it.
    ///
    /// Each entry of `source_route` is one 2-byte repeater hint in send order.
    pub async fn discover_identities(
        &self,
        role_code: Option<u8>,
        capability_bits: Option<u8>,
        node_hint: Option<Vec<u8>>,
        source_route: Vec<Vec<u8>>,
    ) -> Result<(), MobileMeshError> {
        let (response, result) = oneshot::channel();
        self.commands
            .send(WorkerCommand::DiscoverIdentities {
                role_code,
                capability_bits,
                node_hint,
                source_route,
                response,
            })
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)?;
        result
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)?
    }

    /// Ask a group member who is known only by their claimed hint to send
    /// their identity.
    ///
    /// A group message carries a 3-byte hint and nothing else, so there is no
    /// address to unicast a request to. This goes out over the group itself,
    /// filtered to that hint, and only the member it names answers—with a
    /// targeted unicast, since the request carries this phone's full address.
    ///
    /// The request is routed by what that member's own frames have shown:
    /// their observed trace route if one is known, otherwise a flood budget
    /// bounded by the hops their last message took rather than a default.
    pub async fn request_identity_by_hint(
        &self,
        conversation_address: String,
        hint: Vec<u8>,
    ) -> Result<(), MobileMeshError> {
        let hint: [u8; 3] = hint
            .try_into()
            .map_err(|_| MobileMeshError::UnknownConversation)?;
        let (response, result) = oneshot::channel();
        self.commands
            .send(WorkerCommand::RequestIdentityByHint {
                conversation_address,
                hint: NodeHint(hint),
                response,
            })
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)?;
        result
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)?
    }

    /// Ask one repeater which repeaters it knows of, one page at a time.
    ///
    /// Unlike `discover_identities`, which scatters a request and lets the
    /// answers arrive as events, this is one node's own account of its
    /// neighborhood: a single addressed exchange that resolves to what the
    /// repeater answered. A listing too long for one frame comes back with
    /// a cursor, and asking for the next page is a separate call with that
    /// cursor—never followed here, so no tap costs the mesh more than one
    /// exchange. Resolves with `NoAnswer` when the page deadline passes.
    ///
    /// An empty `source_route` asks along whatever route the MAC holds for
    /// the repeater; a non-empty one asks down exactly that path, in send
    /// order, which is how a path still being built reaches its last hop.
    pub async fn request_peer_repeaters_page(
        &self,
        peer_address: String,
        cursor: Option<Vec<u8>>,
        source_route: Vec<Vec<u8>>,
    ) -> Result<MobileMeshPeerRepeatersPageRecord, MobileMeshError> {
        let peer = decode_peer(&peer_address).map_err(|_| MobileMeshError::InvalidPeer)?;
        let source_route = repeater_hints(&source_route)?;
        let (response, result) = oneshot::channel();
        self.commands
            .send(WorkerCommand::PeerRepeatersPage {
                peer,
                cursor,
                source_route,
                response,
            })
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)?;
        result
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)?
    }

    /// Set whether this phone answers Identity Requests with its own
    /// identity—the passive counterpart of [`discover_identities`]:
    /// discoverable phones show up in other people's Discover sessions.
    ///
    /// `name` is the display name carried in replies (truncated to the
    /// 24-byte wire limit). The session starts discoverable with no name;
    /// the app pushes the stored preference and name right after install
    /// and again whenever either changes. Replies are targeted
    /// authenticated unicasts, never broadcasts.
    /// Set the name carried on this phone's own group messages.
    ///
    /// A multicast reaches members holding no identity for us, so a group
    /// message says who sent it or arrives anonymous. Direct messages never
    /// carry it: the recipient authenticated us by key. Empty clears it.
    pub async fn set_chat_display_name(&self, name: String) -> Result<(), MobileMeshError> {
        let (response, result) = oneshot::channel();
        self.commands
            .send(WorkerCommand::SetChatDisplayName { name, response })
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)?;
        result
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)
    }

    /// Set how far the traffic this phone originates may travel.
    ///
    /// `default_hops` is the ceiling on anything sent because somebody
    /// asked—messages, pings, identity and management requests, a manual
    /// advertisement—and what a group registered without a ceiling of
    /// its own uses. `beacon_hops` is the budget on a scheduled beacon.
    /// Either may be zero, which reaches direct neighbors only; neither
    /// may exceed what the flood-hop field can carry. The session starts
    /// at [`DEFAULT_FLOOD_HOPS`] and [`DEFAULT_BEACON_FLOOD_HOPS`]; the
    /// app pushes its stored preference right after install, as it does
    /// the discoverability settings.
    pub async fn set_flood_hops(
        &self,
        default_hops: u8,
        beacon_hops: u8,
    ) -> Result<(), MobileMeshError> {
        if default_hops > umsh_mac::MAX_FLOOD_HOPS || beacon_hops > umsh_mac::MAX_FLOOD_HOPS {
            return Err(MobileMeshError::InvalidRequest);
        }
        let (response, result) = oneshot::channel();
        self.commands
            .send(WorkerCommand::SetFloodHops {
                settings: FloodHopSettings {
                    default_hops,
                    beacon_hops,
                },
                response,
            })
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)?;
        result
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)
    }

    pub async fn set_discoverable(
        &self,
        enabled: bool,
        name: Option<String>,
    ) -> Result<(), MobileMeshError> {
        let (response, result) = oneshot::channel();
        self.commands
            .send(WorkerCommand::SetDiscoverable {
                enabled,
                name,
                response,
            })
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)?;
        result
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)
    }

    /// Set the position this phone's identity carries, or `None` to stop
    /// sharing one.
    ///
    /// Reaches every *live* identity payload—advertisements, manual and
    /// scheduled, and Identity Request replies while discoverable—but
    /// never the shareable QR/URI bundle: that bundle is durable, and a
    /// position frozen into it would go stale and then travel wherever
    /// the QR is pasted. The coordinate is reduced to the cell named by
    /// `precision_bytes` before it is stored, so nothing finer ever sits
    /// in this session, whatever later reads it.
    pub async fn set_advertised_location(
        &self,
        location: Option<MobileMeshSharedLocationRecord>,
    ) -> Result<(), MobileMeshError> {
        let location = location.map(disclosed_cell).transpose()?;
        let (response, result) = oneshot::channel();
        self.commands
            .send(WorkerCommand::SetAdvertisedLocation { location, response })
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)?;
        result
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)
    }

    /// Report the route the MAC will use for the next frame sent to `peer`.
    ///
    /// Read-only: an unregistered peer reads as `Unknown` rather than being
    /// registered as a side effect of being inspected.
    pub async fn peer_route(
        &self,
        peer_address: String,
    ) -> Result<MobileMeshRouteRecord, MobileMeshError> {
        let peer = decode_peer(&peer_address).map_err(|_| MobileMeshError::InvalidPeer)?;
        let (response, result) = oneshot::channel();
        self.commands
            .send(WorkerCommand::PeerRoute { peer, response })
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)?;
        result
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)
    }

    /// Forget the route cached for `peer`, returning whether one was held.
    ///
    /// The peer, its keys, and its counters are untouched; only the learned
    /// path is discarded, so the next send starts over from flood delivery.
    pub async fn clear_peer_route(&self, peer_address: String) -> Result<bool, MobileMeshError> {
        let peer = decode_peer(&peer_address).map_err(|_| MobileMeshError::InvalidPeer)?;
        let (response, result) = oneshot::channel();
        self.commands
            .send(WorkerCommand::ClearPeerRoute { peer, response })
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)?;
        result
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)
    }

    /// Install `path` as the route to `peer` and hold it for `hold_ms`,
    /// registering the peer if needed. A path naming no repeaters is a
    /// direct one.
    ///
    /// While held, no learned path replaces the route and no missed
    /// acknowledgment retires it; a send that misses still falls back to a
    /// flood, and the path that flood teaches is reported as the record's
    /// candidate. When the hold ends the route stays as an ordinary one.
    /// `clear_peer_route` ends the hold.
    pub async fn hold_peer_route(
        &self,
        peer_address: String,
        path: MobileMeshExplicitPath,
        hold_ms: u64,
    ) -> Result<bool, MobileMeshError> {
        let peer = decode_peer(&peer_address).map_err(|_| MobileMeshError::InvalidPeer)?;
        let (hints, flood_hops) = path.checked()?;
        let route = if hints.is_empty() {
            umsh_mac::CachedRoute::Direct
        } else {
            umsh_mac::CachedRoute::source(&hints).ok_or(MobileMeshError::InvalidRoute)?
        };
        let (response, result) = oneshot::channel();
        self.commands
            .send(WorkerCommand::HoldPeerRoute {
                peer,
                route,
                flood_hops,
                hold_ms,
                response,
            })
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)?;
        result
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)
    }

    /// End the hold on `peer`'s route by switching to the path learned while
    /// it was held. `false` when nothing is held or nothing was learned.
    pub async fn adopt_learned_peer_route(
        &self,
        peer_address: String,
    ) -> Result<bool, MobileMeshError> {
        let peer = decode_peer(&peer_address).map_err(|_| MobileMeshError::InvalidPeer)?;
        let (response, result) = oneshot::channel();
        self.commands
            .send(WorkerCommand::AdoptLearnedPeerRoute { peer, response })
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)?;
        result
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)
    }

    /// Open Add Peer's contact exchange (`app-meet.md`) under a fresh
    /// session key, ending any attempt in progress; Try again calls this
    /// too. `model` is this phone's platform id
    /// (`platforms.json`), which its Hellos carry. What Add Peer shows
    /// arrives as `MobileMeshSessionUpdateRecord::meet`.
    pub async fn open_meet(&self, model: u16) -> Result<(), MobileMeshError> {
        self.meet(MeetRequest::Open { model }).await.map(|_| ())
    }

    /// Close Add Peer's contact exchange, backing out of any attempt.
    pub async fn close_meet(&self) -> Result<(), MobileMeshError> {
        self.meet(MeetRequest::Close).await.map(|_| ())
    }

    /// Accept the ask of the device listed as `device`, or else ask it to
    /// exchange contacts, withdrawing this phone's earlier ask. Returns
    /// whether `device` is now asked or accepted.
    pub async fn ask_to_exchange(&self, device: u32) -> Result<bool, MobileMeshError> {
        self.meet(MeetRequest::Ask { device }).await
    }

    /// Decline the ask of the device listed as `device`. Returns whether
    /// it had one. The session goes on.
    pub async fn decline_exchange(&self, device: u32) -> Result<bool, MobileMeshError> {
        self.meet(MeetRequest::Decline { device }).await
    }

    /// Withdraw this phone's own ask. Returns whether one was out. The
    /// session goes on.
    pub async fn withdraw_ask(&self) -> Result<bool, MobileMeshError> {
        self.meet(MeetRequest::Withdraw).await
    }

    /// The holder found the codes the same, sending this phone's identity,
    /// or different, ending the attempt with nothing kept.
    pub async fn confirm_code(&self, same: bool) -> Result<(), MobileMeshError> {
        self.meet(MeetRequest::Confirm { same }).await.map(|_| ())
    }

    /// Back out of the attempt in progress.
    pub async fn cancel_exchange(&self) -> Result<(), MobileMeshError> {
        self.meet(MeetRequest::Cancel).await.map(|_| ())
    }

    /// The longest frame's airtime at the radio's settings
    /// (`PROP_PHY_T_FRAME`), in ms, whenever the radio reports it. The MAC
    /// paces its retries by it, and the exchange its Hellos.
    pub fn set_frame_time_ms(&self, frame_ms: u32) {
        self.frame_ms.store(frame_ms, Ordering::Relaxed);
    }

    /// Build and sign this phone's node-identity bundle without transmitting
    /// it, for embedding in the shareable `umsh:n:` URI and QR code.
    pub async fn sign_identity_bundle(
        &self,
        name: Option<String>,
        timestamp: Option<u32>,
    ) -> Result<Vec<u8>, MobileMeshError> {
        let (response, result) = oneshot::channel();
        self.commands
            .send(WorkerCommand::SignIdentityBundle {
                name,
                timestamp,
                response,
            })
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)?;
        result
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)?
    }

    /// Pairwise key entries for the radio's host peer-key table
    /// (`PROP_HOST_PEER_KEYS`), one per address, derived from the phone
    /// identity on demand. Deterministic per (identity, peer), so a caller
    /// may re-derive freely; the entries carry key material and must go
    /// straight to the radio, never to storage or logs.
    pub async fn host_peer_key_entries(
        &self,
        peer_addresses: Vec<String>,
    ) -> Result<Vec<HostPeerKeyEntryRecord>, MobileMeshError> {
        let peers = peer_addresses
            .iter()
            .map(|address| decode_peer(address).map_err(|_| MobileMeshError::InvalidPeer))
            .collect::<Result<Vec<_>, _>>()?;
        let (response, result) = oneshot::channel();
        self.commands
            .send(WorkerCommand::ExportHostPeerKeys { peers, response })
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)?;
        result
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)?
    }

    pub async fn register_peers(
        &self,
        peers: Vec<MobilePeerRegistrationRecord>,
    ) -> Result<(), MobileMeshError> {
        let peers = peers
            .iter()
            .map(|peer| {
                decode_peer(&peer.address)
                    .map(|key| (key, peer.mobile))
                    .map_err(|_| MobileMeshError::InvalidPeer)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let (response, result) = oneshot::channel();
        self.commands
            .send(WorkerCommand::RegisterPeers { peers, response })
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)?;
        result
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)?
    }

    /// Remove peers from the live MAC. Idempotent: a peer that was never
    /// registered is already in the requested state, so it is not an error.
    /// A removed peer that transmits again may be auto-re-registered
    /// (unpinned) by the MAC—removal here tracks the app's stored peer
    /// list, it is not a block list.
    pub async fn remove_peers(&self, peer_addresses: Vec<String>) -> Result<(), MobileMeshError> {
        let peers = peer_addresses
            .iter()
            .map(|address| decode_peer(address).map_err(|_| MobileMeshError::InvalidPeer))
            .collect::<Result<Vec<_>, _>>()?;
        let (response, result) = oneshot::channel();
        self.commands
            .send(WorkerCommand::RemovePeers { peers, response })
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)?;
        result
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)?
    }

    /// Register groups with the live MAC so their traffic is accepted,
    /// each with the flood-hop ceiling its messages go out under.
    ///
    /// Membership itself is persisted by the platform, which replays the whole
    /// joined set through this call when a session starts. Re-registering a
    /// group already held is harmless, and is how a changed ceiling
    /// takes effect.
    pub async fn register_groups(
        &self,
        groups: Vec<MobileGroupRegistrationRecord>,
    ) -> Result<(), MobileMeshError> {
        let groups = groups
            .into_iter()
            .map(|group| {
                let hops = match group.max_flood_hops {
                    Some(hops) if hops > umsh_mac::MAX_FLOOD_HOPS => {
                        return Err(MobileMeshError::InvalidRequest);
                    }
                    hops => hops,
                };
                let region = group
                    .region_code
                    .map(|code| <[u8; 2]>::try_from(code.as_slice()))
                    .transpose()
                    .map_err(|_| MobileMeshError::InvalidRequest)?;
                Ok((decode_group_key(group.key)?, hops, region))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let digests = groups
            .iter()
            .map(|(key, _, _)| (group_chat_address(key), group_key_digest(key)))
            .collect::<Vec<_>>();
        let (response, result) = oneshot::channel();
        self.commands
            .send(WorkerCommand::RegisterGroups { groups, response })
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)?;
        result
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)??;
        self.group_digests
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend(digests);
        Ok(())
    }

    /// Drop group keys from the live MAC, so their traffic is no longer
    /// decrypted. Idempotent, like [`Self::remove_peers`].
    pub async fn remove_groups(&self, keys: Vec<Vec<u8>>) -> Result<(), MobileMeshError> {
        let addresses = decode_group_keys(keys)?
            .iter()
            .map(group_chat_address)
            .collect();
        self.remove_groups_by_address(addresses).await
    }

    pub fn receive(&self, frame: MobileMeshRxRecord) -> Result<(), MobileMeshError> {
        if frame.data.is_empty() || frame.data.len() > MAX_FRAME_SIZE {
            return Err(MobileMeshError::SessionUnavailable);
        }
        // A full queue is a receive overrun: the frame is lost, as it
        // would be over the air, and counted.
        match self.commands.try_send(WorkerCommand::Receive(frame)) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.dropped.count(Dropped::INBOUND);
                self.wake.notify();
                Ok(())
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Err(MobileMeshError::SessionUnavailable),
        }
    }

    /// Report the actual physical radio result for an outbound
    /// frame. This is intentionally distinct from accepting the frame into the
    /// BLE/CRP queue: the MAC starts ACK and retry timing only after success.
    pub fn complete_outbound_frame(
        &self,
        frame_id: u64,
        transmitted: bool,
    ) -> Result<(), MobileMeshError> {
        self.finish_outbound_frame(
            frame_id,
            if transmitted {
                TransmitOutcome::Sent
            } else {
                TransmitOutcome::Failed
            },
        )
    }

    pub async fn restore_chat(
        &self,
        checkpoints: Vec<MobileChatCheckpointRecord>,
    ) -> Result<(), MobileMeshError> {
        let (response, result) = oneshot::channel();
        self.commands
            .send(WorkerCommand::RestoreChat {
                checkpoints,
                response,
            })
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)?;
        result
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)
    }

    /// Send a message of ours that was not delivered again, as itself: the
    /// frames the platform archived for those of its fragments not yet
    /// acknowledged go again under its wire ID, so a peer that had it keeps
    /// one copy and one that did not gets it as any message. The message may
    /// come from an earlier app launch, by its persisted `(wire_id, epoch)`.
    /// Its frames go under a session with forward secrecy or never under
    /// one, as `forward_secret` says; with it and no session held, one is
    /// asked for, and the frames wait for it.
    ///
    /// The stored message's delivery is pointed at the frames'
    /// transmission before any word of them comes. Fails with
    /// `ChatResendNotInPlace` when the message's stream has moved past it.
    pub async fn resend_chat(
        &self,
        conversation_address: String,
        original: MobileChatOriginalRef,
        frames: Vec<MobileChatArchiveRecord>,
        forward_secret: bool,
    ) -> Result<(), MobileMeshError> {
        let (response, result) = oneshot::channel();
        self.commands
            .send(WorkerCommand::ResendChat {
                conversation_address,
                original,
                frames,
                forward_secret,
                response,
            })
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)?;
        result
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)?
    }

    /// Keep this session's chat in `store`, for the identity
    /// `owner_identity_id`. From now on every chat effect is stored as it
    /// comes, what waited for a store first, and polls report what it
    /// changed. `silent_tests_in` is where
    /// [`Self::set_chat_silent_tests_in`] starts. Fails with
    /// `OperationInProgress` when a store is already attached.
    pub fn attach_chat_store(
        self: Arc<Self>,
        store: Arc<MobileAppStore>,
        owner_identity_id: String,
        silent_tests_in: Option<String>,
    ) -> Result<(), MobileMeshError> {
        self.attach_chat_store_retrying_after(
            store,
            owner_identity_id,
            silent_tests_in,
            chat_store::RETRY_DELAY,
        )
    }

    /// The conversation whose test messages are to arrive silently: never
    /// counted as unread. `EMERGENCY`'s, while the user has not asked to
    /// hear of them; `None` otherwise.
    pub fn set_chat_silent_tests_in(
        &self,
        conversation_address: Option<String>,
    ) -> Result<(), MobileMeshError> {
        self.chat_store
            .get()
            .ok_or(MobileMeshError::SessionUnavailable)?
            .set_silent_tests_in(conversation_address);
        Ok(())
    }

    /// Send a message into a conversation, addressed by a peer's address
    /// or a group's conversation address. The message is stored before
    /// anything goes on the air, and the send runs to its end even if the
    /// caller stops waiting. Needs a store attached.
    pub async fn send_chat(
        &self,
        conversation_address: String,
        request: MobileChatSendRequest,
    ) -> Result<(), MobileChatSendError> {
        let unavailable = MobileChatSendError::NotComposed {
            error: MobileMeshError::SessionUnavailable,
        };
        let store = self.chat_store.get().ok_or(MobileChatSendError::NoStore)?;
        let (response, result) = oneshot::channel();
        store
            .send(ChatStoreCommand::Send {
                conversation_address,
                request: request.into(),
                response,
            })
            .map_err(|_| unavailable.clone())?;
        result.await.map_err(|_| unavailable)?
    }

    /// Ask again for a message missing from a conversation, or the missing
    /// part of one, as the user chose to: `handle`, from a record of
    /// `session_id`, is the gap's placeholder (presence `GapIdle`) or the
    /// partial message. Returns whether a request is on its way; a gap from
    /// an earlier session is no longer held and cannot be asked for.
    pub async fn request_chat_repair(
        &self,
        session_id: u64,
        handle: u32,
    ) -> Result<bool, MobileMeshError> {
        let (response, result) = oneshot::channel();
        self.commands
            .send(WorkerCommand::RequestChatRepair {
                session_id,
                message: handle,
                response,
            })
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)?;
        result
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)
    }

    /// Fail every chat transmission currently owned by the mobile radio
    /// bridge. The platform calls this when ULCP-link delivery failed
    /// after the MAC had accepted the frames, ensuring optimistic UI rows do
    /// not remain in `Sending` indefinitely.
    pub fn fail_outbound_transmissions(&self) -> Result<(), MobileMeshError> {
        if self.commands.is_closed() {
            return Err(MobileMeshError::SessionUnavailable);
        }
        // Poison before anything else: from this instant until the worker
        // handles the failure it requests (the sole clearer), every frame
        // the MAC's in-progress drain loop tries to hand to the platform is
        // suppressed instead of dispatched. Without this, releasing the
        // blocked transmit lets the drain advance to the next queued frame,
        // which samples the post-bump generation and goes out as if healthy.
        self.transmit_completions.poison();
        // Release a transmit wait already in progress; the drain it unblocks
        // is defused by the poison above.
        self.transmit_completions.fail_all();
        Ok(())
    }

    /// Register (or replace) the listener that is told when this session
    /// has new data for `poll_update`. If data is already pending, the
    /// listener fires immediately.
    pub fn set_wake_listener(&self, listener: Arc<dyn MobileMeshWakeListener>) {
        if !self.held.load(Ordering::Acquire) {
            self.wake.set_listener(Some(listener));
        }
    }

    pub fn clear_wake_listener(&self) {
        if !self.held.load(Ordering::Acquire) {
            self.wake.set_listener(None);
        }
    }

    /// What happened since the last poll. Empty while an app core holds
    /// the session.
    pub fn poll_update(&self) -> MobileMeshSessionUpdateRecord {
        if self.held.load(Ordering::Acquire) {
            return MobileMeshSessionUpdateRecord::default();
        }
        self.take_update()
    }
}

impl MobileMeshSession {
    /// Take the session's wake and updates for an app core: from now on
    /// only `listener` is woken, and only `take_update` drains.
    pub(crate) fn hold(&self, listener: Arc<dyn MobileMeshWakeListener>) {
        self.held.store(true, Ordering::Release);
        self.wake.set_listener(Some(listener));
    }

    /// Drop groups from the live MAC by their conversation addresses: the
    /// session already holds each key under its address, so no key need be
    /// read to let one go. [`Self::remove_groups`] comes here by key. A
    /// group the session does not hold is already gone. An address that
    /// is not a group's is `InvalidRequest`.
    pub(crate) async fn remove_groups_by_address(
        &self,
        addresses: Vec<String>,
    ) -> Result<(), MobileMeshError> {
        let short_ids = addresses
            .iter()
            .map(|address| {
                crate::mobile_chat::parse_group_address(address)
                    .ok_or(MobileMeshError::InvalidRequest)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let (response, result) = oneshot::channel();
        self.commands
            .send(WorkerCommand::RemoveGroupsByShortId {
                short_ids,
                response,
            })
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)?;
        result
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)??;
        let mut digests = self
            .group_digests
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for address in addresses {
            digests.remove(&address);
        }
        Ok(())
    }

    /// End the session and wait for its threads: fail every transmission
    /// in flight, so the pump lets go of the MAC; end the worker; then end
    /// the chat store, once it has stored what the worker reported. Called
    /// on the app core's worker, never as a blocking join. Every call on
    /// the session fails with `SessionUnavailable` afterward.
    pub(crate) async fn shutdown(&self) {
        self.transmit_completions.poison();
        self.transmit_completions.fail_all();
        let _ = self.commands.send(WorkerCommand::Shutdown).await;
        let exit = self
            .worker_exit
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(exit) = exit {
            // A worker that never started has dropped its sender.
            let _ = exit.await;
        }
        if let Some(store) = self.chat_store.get() {
            store.stop().await;
        }
    }

    /// Everything waiting for a poll.
    pub(crate) fn take_update(&self) -> MobileMeshSessionUpdateRecord {
        // Re-arm before draining: anything enqueued mid-drain triggers a
        // fresh notification rather than being silently swallowed.
        self.wake.drained();
        // A radio driver, when one is attached, takes the frames itself.
        let outbound_frames = if self.outbound_route.driver().is_some() {
            Vec::new()
        } else {
            self.take_outbound_frames()
        };
        let ping_events: Vec<_> = self
            .events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .try_iter()
            .collect();
        let management_events: Vec<_> = self
            .management
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .try_iter()
            .collect();
        let advertisement_events: Vec<_> = self
            .advertisements
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .try_iter()
            .collect();
        let peer_heard_events = self.peer_heard.take();
        // Each report is whole, so only the latest matters.
        let local_destination_hints = self.local_hints.take();
        let (forward_secret_conversations, pfs_sessions) = self
            .forward_secret_conversations
            .take()
            .map(|report| (report.conversations, report.sessions))
            .unzip();
        let meet = self.meet_states.take();
        for line in self.dropped.report() {
            log::warn!("{line}");
        }
        let chat_changes = self
            .chat_changes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        MobileMeshSessionUpdateRecord {
            outbound_frames,
            ping_events,
            management_events,
            advertisement_events,
            peer_heard_events,
            chat_changes,
            local_destination_hints,
            forward_secret_conversations,
            pfs_sessions,
            meet,
        }
    }
}

/// What the worker reports of forward secrecy, each part whole.
struct SecrecyReport {
    conversations: Vec<String>,
    sessions: Vec<MobilePfsSessionRecord>,
}

impl MobileMeshSession {
    /// Wait until the chat store has stored what the session reported so
    /// far, so a read made next sees it. Nothing to wait for without one.
    pub(crate) async fn flush_chat(&self) {
        let Some(store) = self.chat_store.get() else {
            return;
        };
        let (done, flushed) = tokio::sync::oneshot::channel();
        if store.send(ChatStoreCommand::Flush { done }).is_ok() {
            let _ = flushed.await;
        }
    }

    /// The faults the chat store meets, once one is attached.
    #[cfg(test)]
    pub(crate) fn chat_faults(&self) -> Option<Arc<ChatStoreFaults>> {
        self.chat_store.get().map(|store| store.faults.clone())
    }

    /// Hand this session's outbound frames to a radio driver instead of
    /// `poll_update`, taking them from whichever driver had them. The
    /// driver is told at once, for frames queued before it arrived.
    pub(crate) fn route_outbound_to(&self, driver: Arc<dyn MeshOutboundListener>) {
        *self
            .outbound_route
            .driver
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(driver.clone());
        driver.outbound_ready();
    }

    /// Hand the outbound frames back to `poll_update`, if `driver` is
    /// still the one taking them. A driver the session has since been
    /// taken from must not undo the route of the one that has it now.
    pub(crate) fn stop_routing_outbound_to(&self, driver: &Arc<dyn MeshOutboundListener>) {
        {
            let mut current = self
                .outbound_route
                .driver
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if !current
                .as_ref()
                .is_some_and(|current| std::ptr::addr_eq(Arc::as_ptr(current), Arc::as_ptr(driver)))
            {
                return;
            }
            *current = None;
        }
        // Frames the driver left queued are the platform's to drain now.
        self.wake.notify();
    }

    /// Every outbound frame queued so far.
    pub(crate) fn take_outbound_frames(&self) -> Vec<MobileMeshOutboundFrameRecord> {
        self.outbound
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .try_iter()
            .collect()
    }

    async fn meet(&self, request: MeetRequest) -> Result<bool, MobileMeshError> {
        let (response, result) = oneshot::channel();
        self.commands
            .send(WorkerCommand::Meet { request, response })
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)?;
        result
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)
    }

    /// Allocate an operation identifier and hand the request to the
    /// worker, which owns the administrator engine.
    fn begin_management(
        &self,
        peer_address: String,
        request: ManagementRequest,
    ) -> Result<u64, MobileMeshError> {
        let peer = decode_peer(&peer_address).map_err(|_| MobileMeshError::InvalidPeer)?;
        let operation_id = self.next_operation_id()?;
        self.commands
            .try_send(WorkerCommand::Manage {
                operation_id,
                peer,
                request,
            })
            .map_err(command_refused)?;
        Ok(operation_id)
    }

    fn next_operation_id(&self) -> Result<u64, MobileMeshError> {
        let mut next = self
            .next_operation_id
            .lock()
            .map_err(|_| MobileMeshError::SessionUnavailable)?;
        let current = *next;
        *next = next.wrapping_add(1).max(1);
        Ok(current)
    }

    fn attach_chat_store_retrying_after(
        self: Arc<Self>,
        store: Arc<MobileAppStore>,
        owner_identity_id: String,
        silent_tests_in: Option<String>,
        retry_delay: Duration,
    ) -> Result<(), MobileMeshError> {
        if self.chat_store.get().is_some() {
            return Err(MobileMeshError::OperationInProgress);
        }
        let chat_store = ChatStore::start(
            &self,
            store,
            owner_identity_id,
            silent_tests_in,
            self.chat_ready.clone(),
            retry_delay,
        )?;
        self.chat_store
            .set(chat_store)
            .map_err(|_| MobileMeshError::OperationInProgress)?;
        // Whatever waited for the store is stored now.
        self.chat_ready.notify_one();
        Ok(())
    }

    /// Add what stored chat effects changed to what the next poll reports.
    fn publish_chat_changes(&self, changes: MobileChatChangesRecord) {
        if changes.is_empty() {
            return;
        }
        self.chat_changes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_or_insert_with(MobileChatChangesRecord::default)
            .merge(changes);
        self.wake.notify();
    }

    /// Release a stored compose batch's frames to the radio.
    async fn commit_chat_batch(&self, batch_id: u64) -> Result<(), MobileMeshError> {
        let (response, result) = oneshot::channel();
        self.commands
            .send(WorkerCommand::CommitChatBatch { batch_id, response })
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)?;
        result
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)?
    }

    /// Give up on a compose batch the store could not keep, rebuilding
    /// the engine from the store's checkpoints.
    async fn reject_chat_batch(
        &self,
        batch_id: u64,
        checkpoints: Vec<MobileChatCheckpointRecord>,
    ) -> Result<(), MobileMeshError> {
        let (response, result) = oneshot::channel();
        self.commands
            .send(WorkerCommand::RejectChatBatch {
                batch_id,
                checkpoints,
                response,
            })
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)?;
        result
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)?
    }

    /// Answer a repair request with what the store holds.
    fn apply_chat_archive_result(
        &self,
        request_id: u32,
        kind: MobileChatArchiveResultKind,
        payload: Vec<u8>,
    ) -> Result<(), MobileMeshError> {
        self.commands
            .try_send(WorkerCommand::ChatArchiveResult {
                request_id,
                kind,
                payload,
            })
            .map_err(command_refused)
    }

    async fn compose_chat(
        &self,
        conversation_address: String,
        client_token: u32,
        request: ChatComposeRequest,
    ) -> Result<MobileChatComposeBatchRecord, MobileMeshError> {
        // Resolved on the worker, which owns the group registry an address
        // may need to be interpreted against.
        let (response, result) = oneshot::channel();
        self.commands
            .send(WorkerCommand::ComposeChat {
                conversation_address,
                client_token,
                request,
                response,
            })
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)?;
        result
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)?
    }

    /// Construct a session whose worker runtime starts with tokio's clock
    /// paused (test builds only). Timers auto-advance whenever the worker is
    /// otherwise idle, so multi-second protocol deadlines—MAC ACK
    /// timeouts, ping timeouts, repair timers—resolve in wall-clock
    /// milliseconds without changing any production code path.
    ///
    /// The one exception is the transmit completion timeout, which is off:
    /// the platform completing a frame is the test thread, running in real
    /// time, and an idle worker would fast-forward past any virtual
    /// deadline before it got there.
    #[cfg(test)]
    async fn new_with_virtual_time(
        identity: Arc<MobileIdentity>,
        counter_store: Arc<MobileCounterStore>,
    ) -> Result<Arc<Self>, MobileMeshError> {
        Self::build(NodeOptions::default(), identity, counter_store, true, None).await
    }

    /// [`new_with_virtual_time`](Self::new_with_virtual_time), for the
    /// app core's tests.
    #[cfg(test)]
    pub(crate) async fn start_on_virtual_time(
        identity: Arc<MobileIdentity>,
        counter_store: Arc<MobileCounterStore>,
    ) -> Result<Arc<Self>, MobileMeshError> {
        Self::new_with_virtual_time(identity, counter_store).await
    }

    /// [`new_with_virtual_time`](Self::new_with_virtual_time), with a
    /// transmit completion timeout, for testing that timeout.
    #[cfg(test)]
    async fn new_with_virtual_time_and_completion_timeout(
        identity: Arc<MobileIdentity>,
        counter_store: Arc<MobileCounterStore>,
        completion_timeout: Duration,
    ) -> Result<Arc<Self>, MobileMeshError> {
        Self::build(
            NodeOptions::default(),
            identity,
            counter_store,
            true,
            Some(completion_timeout),
        )
        .await
    }

    /// A session for a node other than this phone, as `options` say.
    pub(crate) async fn start_node(
        options: NodeOptions,
        identity: Arc<MobileIdentity>,
        counter_store: Arc<MobileCounterStore>,
    ) -> Result<Arc<Self>, MobileMeshError> {
        Self::build(
            options,
            identity,
            counter_store,
            false,
            Some(TRANSMIT_COMPLETION_TIMEOUT),
        )
        .await
    }

    /// Send `payload`, its payload-type octet first, to `to` as a response
    /// over the carriage its request arrived on: `group` when that was a
    /// group unicast. `ack_mic` is the request's, so the response
    /// acknowledges it should the standalone acknowledgment be lost.
    pub(crate) async fn send_response(
        &self,
        to: PublicKey,
        group: Option<GroupKey>,
        ack_mic: Option<[u8; 4]>,
        payload: Vec<u8>,
    ) -> Result<(), MobileMeshError> {
        let (response, result) = oneshot::channel();
        self.commands
            .send(WorkerCommand::SendResponse {
                to,
                group,
                ack_mic,
                payload,
                response,
            })
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)?;
        result
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)?
    }

    async fn build(
        options: NodeOptions,
        identity: Arc<MobileIdentity>,
        counter_store: Arc<MobileCounterStore>,
        virtual_time: bool,
        completion_timeout: Option<Duration>,
    ) -> Result<Arc<Self>, MobileMeshError> {
        let (commands, command_rx) = mpsc::channel(COMMAND_DEPTH);
        let wake = Arc::new(WakeSignal::new());
        let dropped = Arc::new(Dropped::new());
        let (mut outbound_tx, outbound) =
            notifying_channel(OUTBOUND_DEPTH, &wake, &dropped, Dropped::OUTBOUND);
        let outbound_route = Arc::new(OutboundRoute {
            driver: Mutex::new(None),
        });
        outbound_tx.ready = Some(outbound_route.clone());
        let (event_tx, events) = notifying_channel(REPORT_DEPTH, &wake, &dropped, Dropped::PINGS);
        let (management_tx, management) =
            notifying_channel(REPORT_DEPTH, &wake, &dropped, Dropped::MANAGEMENT);
        let (advertisement_tx, advertisements) =
            notifying_channel(REPORT_DEPTH, &wake, &dropped, Dropped::ADVERTISEMENTS);
        let (mut chat_event_tx, chat_events) =
            notifying_channel(CHAT_EVENT_DEPTH, &wake, &dropped, Dropped::CHAT);
        let chat_ready = Arc::new(Notify::new());
        chat_event_tx.ready = Some(chat_ready.clone());
        let peer_heard = Arc::new(HeardSlot::new(&wake, &dropped));
        let local_hints = Arc::new(Slot::new(&wake));
        let forward_secret_conversations = Arc::new(Slot::new(&wake));
        let meet_states = Arc::new(Slot::new(&wake));
        let frame_ms = Arc::new(AtomicU32::new(0));
        let worker_frame_ms = frame_ms.clone();
        let worker_dropped = dropped.clone();
        let worker_peer_heard = peer_heard.clone();
        let worker_local_hints = local_hints.clone();
        let worker_forward_secret_conversations = forward_secret_conversations.clone();
        let worker_meet_states = meet_states.clone();
        let (ready_tx, ready_rx) = oneshot::channel();
        let (exit_tx, exit_rx) = oneshot::channel();
        let worker_identity = identity.take_for_session()?;
        let local_key = *worker_identity.public_key();
        let transmit_completions = Arc::new(BridgeTransmitCompletions::new(completion_timeout));
        let worker_transmit_completions = transmit_completions.clone();

        std::thread::Builder::new()
            .name("umsh-mobile-mesh".to_owned())
            // The whole 64-peer MAC lives inside the worker future, and the
            // future is polled (and moved during construction) on this
            // thread's stack. The platform default (512 KiB–2 MiB for
            // secondary threads) is not enough headroom for that.
            .stack_size(16 * 1024 * 1024)
            .spawn(move || {
                let mut builder = tokio::runtime::Builder::new_current_thread();
                builder.enable_time();
                #[cfg(test)]
                if virtual_time {
                    builder.start_paused(true);
                }
                #[cfg(not(test))]
                let _ = virtual_time;
                let runtime = match builder.build() {
                    Ok(runtime) => runtime,
                    Err(_) => {
                        let _ = ready_tx.send(Err(MobileMeshError::SessionUnavailable));
                        return;
                    }
                };
                let local = tokio::task::LocalSet::new();
                // Boxed so the future's state—which embeds the MAC and its
                // peer tables by value—lives on the heap rather than in
                // this thread's stack frame.
                local.block_on(
                    &runtime,
                    Box::pin(run_worker(
                        options,
                        worker_identity,
                        SharedCounterStore(counter_store),
                        command_rx,
                        worker_dropped,
                        outbound_tx,
                        worker_transmit_completions,
                        event_tx,
                        management_tx,
                        advertisement_tx,
                        worker_peer_heard,
                        worker_local_hints,
                        worker_forward_secret_conversations,
                        worker_meet_states,
                        worker_frame_ms,
                        chat_event_tx,
                        ready_tx,
                    )),
                );
                // Everything the worker held goes before the exit is told.
                drop(local);
                drop(runtime);
                let _ = exit_tx.send(());
            })
            .map_err(|_| MobileMeshError::SessionUnavailable)?;

        ready_rx
            .await
            .map_err(|_| MobileMeshError::SessionUnavailable)??;
        Ok(Arc::new(Self {
            local_key,
            commands,
            outbound,
            outbound_route,
            transmit_completions,
            events,
            management,
            advertisements,
            peer_heard,
            local_hints,
            forward_secret_conversations,
            meet_states,
            frame_ms,
            chat_events,
            chat_ready,
            chat_store: OnceLock::new(),
            chat_changes: Mutex::new(None),
            group_digests: Mutex::new(HashMap::new()),
            dropped,
            next_operation_id: Mutex::new(1),
            wake,
            held: AtomicBool::new(false),
            worker_exit: Mutex::new(Some(exit_rx)),
        }))
    }
}

impl Drop for MobileMeshSession {
    fn drop(&mut self) {
        self.transmit_completions.fail_all();
        // Best effort: a full queue still ends the worker, once it has
        // taken what is queued and finds the channel closed.
        let _ = self.commands.try_send(WorkerCommand::Shutdown);
    }
}

/// Reduce a platform reading to the cell it discloses.
///
/// The integer path (`from_e7`) rather than the float one: it is exact at
/// every precision the format carries, so the cell a listener decodes is
/// the cell that was chosen, not its floating-point neighbour.
fn disclosed_cell(record: MobileMeshSharedLocationRecord) -> Result<NodeLocation, MobileMeshError> {
    if !(1..=MAX_PRECISION).contains(&record.precision_bytes)
        || !record.latitude_degrees.is_finite()
        || record.latitude_degrees.abs() > 90.0
        || !record.longitude_degrees.is_finite()
        || record.longitude_degrees.abs() > 180.0
    {
        return Err(MobileMeshError::InvalidLocation);
    }
    Ok(NodeLocation::from_e7(
        (record.latitude_degrees * 1e7).round() as i32,
        (record.longitude_degrees * 1e7).round() as i32,
        record.precision_bytes,
    ))
}

/// What a session's node says it is.
#[derive(Clone, Copy, Debug)]
pub(crate) struct NodeKind {
    pub(crate) role: NodeRole,
    pub(crate) capabilities: NodeCapabilities,
}

impl NodeKind {
    /// This phone: role Chat, capabilities Mobile and Text messages.
    pub(crate) const PHONE: Self = Self {
        role: NodeRole::Chat,
        capabilities: NodeCapabilities::MOBILE.union(NodeCapabilities::TEXT_MESSAGES),
    };
}

/// Handed each packet the node accepts, after presence is noted and ahead
/// of the session's own handlers; claims the packet by answering `true`.
/// It runs on the session's worker, inside the MAC's borrow, so it only
/// takes note and hands work elsewhere.
pub(crate) type ReceiveTap = Box<dyn FnMut(&ReceivedPacketRef<'_>) -> bool + Send>;

/// How a session's node differs from this phone's. Crate-internal: the
/// staging air's nodes are sessions too.
pub(crate) struct NodeOptions {
    pub(crate) kind: NodeKind,
    /// Forward as a repeater, and answer Peer Repeaters Requests.
    pub(crate) repeater: bool,
    pub(crate) tap: Option<ReceiveTap>,
}

impl Default for NodeOptions {
    fn default() -> Self {
        Self {
            kind: NodeKind::PHONE,
            repeater: false,
            tap: None,
        }
    }
}

/// The identity profile a node's Identity Request responder serves: the
/// same role and capabilities statement its signed advertisement makes,
/// with the display name truncated identically and the same disclosed
/// location, so a node that asks and a node that listens hear one
/// description.
fn identity_profile(
    kind: NodeKind,
    public_key: PublicKey,
    name: Option<&str>,
    location: Option<NodeLocation>,
) -> NodeIdentityProfile {
    let mut profile = NodeIdentityProfile::new(public_key, kind.role, kind.capabilities);
    profile.name = name
        .map(|name| umsh_grapheme::cut(name, 24).to_owned())
        .filter(|name| !name.is_empty());
    profile.location = location;
    profile
}

/// A node's identity: its kind, optional display name (truncated to the
/// 24-byte wire limit between grapheme clusters), and the disclosed
/// location when one is being shared.
fn identity_payload(
    kind: NodeKind,
    name: Option<&str>,
    timestamp: Option<u32>,
    location: Option<NodeLocation>,
) -> NodeIdentityPayload {
    let name = name
        .map(|name| umsh_grapheme::cut(name, 24).to_owned())
        .filter(|name| !name.is_empty());
    NodeIdentityPayload {
        role: kind.role,
        capabilities: kind.capabilities,
        name,
        location,
        altitude_m: None,
        timestamp,
        supported_regions: None,
        nonce: None,
        signature: None,
    }
}

/// The advertisement frame's payload: [`identity_payload`] behind
/// its payload-type byte, with no signature of its own. The frame that
/// carries it is signed, which is what authenticates it.
fn advertisement_payload(
    kind: NodeKind,
    name: Option<&str>,
    timestamp: Option<u32>,
    location: Option<NodeLocation>,
    capacity: usize,
) -> Result<Vec<u8>, MobileMeshError> {
    let mut frame = vec![0u8; capacity.max(1)];
    frame[0] = PayloadType::NodeIdentity as u8;
    let len = identity_payload(kind, name, timestamp, location)
        .encode(&mut frame[1..])
        .map_err(|_| MobileMeshError::SendFailed)?;
    frame.truncate(1 + len);
    Ok(frame)
}

/// Build a node's signed standalone node-identity bundle, what a
/// QR code or an exported contact carries: [`identity_payload`] with
/// its detached signature. The result is ROLE through the trailing 64-byte
/// signature, without the payload-type byte.
async fn build_signed_identity_bundle(
    signer: &SoftwareIdentity,
    kind: NodeKind,
    name: Option<&str>,
    timestamp: Option<u32>,
    location: Option<NodeLocation>,
) -> Result<Vec<u8>, MobileMeshError> {
    let payload = identity_payload(kind, name, timestamp, location);
    let mut buf = [0u8; 192];
    let len = payload
        .encode_for_signing(&mut buf)
        .map_err(|_| MobileMeshError::SendFailed)?;
    let signature = signer
        .sign(&buf[..len])
        .await
        .map_err(|_| MobileMeshError::SendFailed)?;
    let mut bundle = buf[..len].to_vec();
    bundle.extend_from_slice(&signature);
    Ok(bundle)
}

/// Encode a management request, which must fit one Node Management
/// payload. The frame's TID is ignored over this binding—the envelope
/// token is what correlates a response—so every request carries zero.
fn encode_management(
    build: impl FnOnce(&mut [u8]) -> Result<usize, umsh_ulcp::frame::WriteError>,
) -> Result<Vec<u8>, MobileMeshError> {
    let mut buf = vec![0u8; umsh_node_mgmt::REQUEST_MAX];
    let len = build(&mut buf).map_err(|_| MobileMeshError::InvalidRequest)?;
    buf.truncate(len);
    Ok(buf)
}

/// A read of a named set of properties, one batch at a time.
///
/// The caller says what to ask for, which is what keeps a screenful of
/// settings from costing a whole-device read. Everything out of an
/// administrator's reach is dropped before a single frame goes on the
/// air.
struct FetchCrawl {
    /// Whether the device answers multi-property requests. A hint from
    /// the caller, corrected by the device the moment it declines one.
    multi: bool,
    /// What the outstanding request asked for, in order.
    asked: Vec<u32>,
    /// What is still to be asked for.
    pending: VecDeque<u32>,
    /// Every answer so far, refusals included: a property the device
    /// would not report is a different thing from one nobody asked for,
    /// and only the caller can tell what that means for its screen.
    answers: Vec<MobileMeshManagementAnswerRecord>,
}

impl FetchCrawl {
    fn new(properties: Vec<u32>, multi_hint: bool) -> Self {
        let mut pending = properties;
        pending.dedup();
        Self {
            multi: multi_hint,
            asked: Vec::new(),
            pending: pending.into(),
            answers: Vec::new(),
        }
    }

    /// The next request, or `None` when there is nothing left to ask.
    ///
    /// A multi-property request asks for as many keys as its frame holds.
    /// How much the device answers is the device's to decide: it stops
    /// before its reply outgrows what it can retain, carries the rest over
    /// cursors, and whatever it did not reach is asked for again. Asking
    /// for less than fits only adds exchanges.
    fn next_request(&mut self) -> Result<Option<Vec<u8>>, MobileMeshError> {
        let batch = if self.multi {
            let header = encode_management(|buf| frame::prop_multi_get(buf, 0, &[]))?.len();
            let mut room = umsh_node_mgmt::REQUEST_MAX.saturating_sub(header);
            self.pending
                .iter()
                .take_while(|key| {
                    let len = umsh_ulcp::pui::encoded_len(**key);
                    let fits = len <= room;
                    room = room.saturating_sub(len);
                    fits
                })
                .count()
                .max(1)
        } else {
            1
        };
        self.asked = self
            .pending
            .drain(..batch.min(self.pending.len()))
            .collect();
        match self.asked.as_slice() {
            [] => Ok(None),
            [key] => encode_management(|buf| frame::prop_get(buf, 0, *key)).map(Some),
            keys => encode_management(|buf| frame::prop_multi_get(buf, 0, keys)).map(Some),
        }
    }

    /// Take in one answer.
    fn receive(&mut self, reply: &[u8]) -> Result<(), MobileMeshError> {
        if let [key] = self.asked.as_slice() {
            let key = *key;
            match umsh_ulcp::reply::property(key, reply) {
                Ok(answer) => self.answers.push(answer_record(key, answer)),
                Err(_) => return Err(MobileMeshError::InvalidRequest),
            }
            return Ok(());
        }

        let asked = core::mem::take(&mut self.asked);
        let Ok(entries) = umsh_ulcp::reply::entries(&asked, reply) else {
            // The device declined the command rather than the properties,
            // which is what one without `CAP_CMD_MULTI` does. Ask again one
            // at a time; the hint said otherwise, but the device is the
            // authority on itself.
            self.multi = false;
            for key in asked.into_iter().rev() {
                self.pending.push_front(key);
            }
            return Ok(());
        };
        let mut answered = 0usize;
        for (key, answer) in entries.flatten() {
            answered += 1;
            self.answers.push(answer_record(key, answer));
        }
        // A device stops before its answer overflows rather than
        // truncating one, so whatever it did not reach is simply asked for
        // again. An answer that reached nothing would ask forever, so that
        // batch is broken up instead.
        if answered == 0 {
            self.multi = false;
        }
        for key in asked.into_iter().skip(answered).rev() {
            self.pending.push_front(key);
        }
        Ok(())
    }
}

/// What the phone is doing with one device, and how to read what comes
/// back.
enum ManagementPlan {
    One(ReplyShape),
    Fetch(FetchCrawl),
}

/// One outstanding management operation.
struct ManagementJob<M: MacBackend> {
    operation_id: u64,
    peer: PublicKey,
    manager: umsh_node_mgmt::NodeManager<M>,
    plan: ManagementPlan,
    /// The last REMAINING reported, so progress is emitted when the device
    /// says something new rather than on every service call.
    reported_remaining: Option<u32>,
}

impl<M: MacBackend> ManagementJob<M> {
    fn event(&self, outcome: MobileMeshManagementOutcome) -> MobileMeshManagementEventRecord {
        MobileMeshManagementEventRecord {
            operation_id: self.operation_id,
            peer_address: encode_peer_address(&self.peer),
            outcome,
            answers: Vec::new(),
            status_code: None,
            refusal: refusal(None),
            remaining_octets: self.manager.remaining(),
            properties_remaining: match &self.plan {
                ManagementPlan::Fetch(crawl) => Some(crawl.pending.len() as u32),
                ManagementPlan::One(_) => None,
            },
        }
    }

    /// A report of what the device is still holding back, the first time
    /// it says so and whenever the number changes.
    fn progress(&mut self) -> Option<MobileMeshManagementEventRecord> {
        let remaining = self.manager.remaining();
        if remaining.is_none() || remaining == self.reported_remaining {
            return None;
        }
        self.reported_remaining = remaining;
        Some(self.event(MobileMeshManagementOutcome::Progress))
    }

    /// Read a finished exchange. `None` means another exchange was begun
    /// and the operation continues.
    fn settle(
        &mut self,
        outcome: umsh_node_mgmt::Outcome,
        now_ms: u64,
    ) -> Option<MobileMeshManagementEventRecord> {
        match outcome {
            umsh_node_mgmt::Outcome::Failed(umsh_node_mgmt::Failure::TimedOut) => {
                return Some(self.event(MobileMeshManagementOutcome::TimedOut));
            }
            umsh_node_mgmt::Outcome::Failed(umsh_node_mgmt::Failure::Unreachable) => {
                return Some(self.event(MobileMeshManagementOutcome::Unreachable));
            }
            umsh_node_mgmt::Outcome::Failed(_) => {
                return Some(self.event(MobileMeshManagementOutcome::Failed));
            }
            umsh_node_mgmt::Outcome::NoResponse => {
                return Some(match self.plan {
                    // Only a reset-class command is answered by nothing.
                    ManagementPlan::One(ReplyShape::Acknowledgment) => {
                        self.event(MobileMeshManagementOutcome::Acknowledged)
                    }
                    _ => self.event(MobileMeshManagementOutcome::Failed),
                });
            }
            // The reply is the reassembly buffer, which the manager hands
            // out whole; its length is not needed separately.
            umsh_node_mgmt::Outcome::Replied { .. } => {}
        }

        match &mut self.plan {
            ManagementPlan::One(shape) => {
                let shape = shape.clone();
                Some(self.replied(&shape))
            }
            ManagementPlan::Fetch(crawl) => {
                if crawl.receive(self.manager.reply()).is_err() {
                    return Some(self.event(MobileMeshManagementOutcome::Failed));
                }
                match crawl.next_request() {
                    Ok(Some(request)) => match self.manager.begin(&request, now_ms) {
                        Ok(()) => {
                            self.reported_remaining = None;
                            None
                        }
                        Err(_) => Some(self.event(MobileMeshManagementOutcome::Failed)),
                    },
                    Ok(None) => Some(self.fetched()),
                    Err(_) => Some(self.event(MobileMeshManagementOutcome::Failed)),
                }
            }
        }
    }

    /// Report a single exchange's reply, read against the shape that was
    /// asked for.
    fn replied(&self, shape: &ReplyShape) -> MobileMeshManagementEventRecord {
        let reply = self.manager.reply();
        let mut event = self.event(MobileMeshManagementOutcome::Replied);
        match shape {
            ReplyShape::Property(key) => match umsh_ulcp::reply::property(*key, reply) {
                Ok(answer) => event.answers.push(answer_record(*key, answer)),
                Err(_) => return self.event(MobileMeshManagementOutcome::Failed),
            },
            ReplyShape::Entries(keys) => match umsh_ulcp::reply::entries(keys, reply) {
                Ok(entries) => {
                    for (key, answer) in entries.flatten() {
                        event.answers.push(answer_record(key, answer));
                    }
                }
                // A device without `CAP_CMD_MULTI` declines the command
                // itself, which is an answer about the request rather than
                // about any one property.
                Err(_) => event.status_code = umsh_ulcp::reply::status_of(reply).map(|s| s.0),
            },
            // A reset the device answered anyway—`CMD_RESTORE` with no
            // snapshot to restore—reports like any other status.
            ReplyShape::Status | ReplyShape::Acknowledgment => {
                match umsh_ulcp::reply::status_of(reply) {
                    Some(status) => event.status_code = Some(status.0),
                    None => return self.event(MobileMeshManagementOutcome::Failed),
                }
            }
        }
        event.refusal = refusal(event.status_code);
        event
    }

    /// Hand back everything a finished crawl collected.
    ///
    /// Undecoded on purpose: what these values mean is the caller's
    /// question, and it asked for a particular set of properties because
    /// it already knew what it wanted with them.
    fn fetched(&mut self) -> MobileMeshManagementEventRecord {
        let ManagementPlan::Fetch(crawl) = &mut self.plan else {
            return self.event(MobileMeshManagementOutcome::Failed);
        };
        let answers = core::mem::take(&mut crawl.answers);
        let mut event = self.event(MobileMeshManagementOutcome::Replied);
        event.answers = answers;
        event
    }
}

/// Present the answers to a management read as the property frames the
/// ULCP inspectors read.
///
/// A mesh answer and a GATT property frame carry the same thing—a
/// property and what the device said it is worth—so the decoders are
/// the same decoders. Refusals drop out here: they are answers *about* a
/// property rather than values of one, and the event still carries them
/// for a caller that needs to know which.
pub fn ulcp_records_from_answers(
    answers: Vec<MobileMeshManagementAnswerRecord>,
) -> Vec<UlcpPropertyFrameRecord> {
    answers
        .into_iter()
        .filter_map(|answer| {
            Some(crate::ulcp::ulcp_property_record(
                answer.property_id,
                answer.value?,
            ))
        })
        .collect()
}

fn answer_record(
    property_id: u32,
    answer: umsh_ulcp::reply::Answer<'_>,
) -> MobileMeshManagementAnswerRecord {
    MobileMeshManagementAnswerRecord {
        property_id,
        value: answer.value().map(<[u8]>::to_vec),
        status_code: answer.status().map(|status| status.0),
        refusal: refusal(answer.status().map(|status| status.0)),
    }
}

/// Report an operation that ended without ever going on the air.
fn emit_management_end(
    events: &NotifyingSender<MobileMeshManagementEventRecord>,
    operation_id: u64,
    peer: &PublicKey,
    outcome: MobileMeshManagementOutcome,
) {
    let _ = events.send(MobileMeshManagementEventRecord {
        operation_id,
        peer_address: encode_peer_address(peer),
        outcome,
        answers: Vec::new(),
        status_code: None,
        refusal: refusal(None),
        remaining_octets: None,
        properties_remaining: None,
    });
}

/// One device's management: the operation on the air, the ones waiting
/// their turn behind it, and the token counter every exchange with it
/// draws from.
///
/// One per device rather than one per phone. An administrator may have
/// only one exchange outstanding with a device, but nothing ties two
/// devices together, so an operator asking two of them for something
/// sends both at once.
struct ManagementLane<M: MacBackend> {
    active: Option<ManagementJob<M>>,
    waiting: VecDeque<(u64, ManagementRequest)>,
    /// A device holds every answered token against retransmission, and a
    /// request reusing one is answered with the old exchange's response
    /// and never runs. An operation consumes as many tokens as it has
    /// batches and continuations, so the count carries across this
    /// device's operations—and is seeded randomly, so a fresh session
    /// cannot land on tokens the device still retains from the last one.
    token: u16,
}

impl<M: MacBackend> ManagementLane<M> {
    fn new() -> Self {
        Self {
            active: None,
            waiting: VecDeque::new(),
            token: rand::random(),
        }
    }
}

/// Carry one device's operations as far as they go right now: service the
/// one on the air, and start the next as each one ends.
async fn drive_management<M: MacBackend>(
    node: &LocalNode<M>,
    peer: PublicKey,
    lane: &mut ManagementLane<M>,
    now_ms: u64,
    flood_hops: u8,
    events: &NotifyingSender<MobileMeshManagementEventRecord>,
) {
    loop {
        if lane.active.is_none() {
            let Some((operation_id, request)) = lane.waiting.pop_front() else {
                return;
            };
            lane.active = start_management(
                node,
                operation_id,
                peer,
                request,
                now_ms,
                lane.token,
                flood_hops,
            )
            .await;
            if lane.active.is_none() {
                emit_management_end(
                    events,
                    operation_id,
                    &peer,
                    MobileMeshManagementOutcome::Failed,
                );
                continue;
            }
        }
        service_management(&mut lane.active, now_ms, events, &mut lane.token).await;
        if lane.active.is_some() {
            return;
        }
    }
}

/// Stop one operation wherever it stands, answering with the device whose
/// queue it was in so the caller can start what waited behind it.
///
/// An operation on the air is abandoned rather than dropped: the MAC stops
/// retrying it, and the token count moves past it so nothing reissues a
/// token the device may answer late.
async fn cancel_management<M: MacBackend>(
    lanes: &mut BTreeMap<[u8; 32], ManagementLane<M>>,
    operation_id: u64,
    events: &NotifyingSender<MobileMeshManagementEventRecord>,
) -> Option<PublicKey> {
    for (key, lane) in lanes.iter_mut() {
        if let Some(active) = lane
            .active
            .as_mut()
            .filter(|active| active.operation_id == operation_id)
        {
            active.manager.abandon().await;
            lane.token = active.manager.counter();
            let _ = events.send(active.event(MobileMeshManagementOutcome::Canceled));
            lane.active = None;
            return Some(PublicKey(*key));
        }
        if let Some(position) = lane.waiting.iter().position(|(id, _)| *id == operation_id) {
            lane.waiting.remove(position);
            let peer = PublicKey(*key);
            emit_management_end(
                events,
                operation_id,
                &peer,
                MobileMeshManagementOutcome::Canceled,
            );
            return Some(peer);
        }
    }
    None
}

/// Register the target and put the first request on the air.
async fn start_management<M: MacBackend>(
    node: &LocalNode<M>,
    operation_id: u64,
    peer: PublicKey,
    request: ManagementRequest,
    now_ms: u64,
    token_seed: u16,
    flood_hops: u8,
) -> Option<ManagementJob<M>> {
    let connection = node.peer(peer).await.ok()?;
    let mut manager = umsh_node_mgmt::NodeManager::new(connection, token_seed);
    // An acknowledgment is what completes a reset and what turns an
    // unreachable device into an early answer; a flood budget and a trace
    // route are what get a first request to a device no route is known
    // for, and teach the MAC the way back. A device worth managing
    // remotely is one that is not in the room, so the budget is the same
    // one every other asked-for send gets.
    *manager.send_options_mut() = with_flood_reach(SendOptions::default(), flood_hops)
        .with_ack_requested(true)
        .with_trace();
    let (plan, request) = match request {
        ManagementRequest::One { frame, shape } => (ManagementPlan::One(shape), frame),
        ManagementRequest::Fetch {
            property_ids,
            multi_hint,
        } => {
            let mut crawl = FetchCrawl::new(property_ids, multi_hint);
            let request = crawl.next_request().ok()??;
            (ManagementPlan::Fetch(crawl), request)
        }
    };
    manager.begin(&request, now_ms).ok()?;
    Some(ManagementJob {
        operation_id,
        peer,
        manager,
        plan,
        reported_remaining: None,
    })
}

/// Carry the outstanding operation as far as it goes right now, clearing
/// it and reporting once it ends.
async fn service_management<M: MacBackend>(
    job: &mut Option<ManagementJob<M>>,
    now_ms: u64,
    events: &NotifyingSender<MobileMeshManagementEventRecord>,
    token: &mut u16,
) {
    let Some(active) = job.as_mut() else {
        return;
    };
    loop {
        let progress = active.manager.service(now_ms).await;
        // The service call may have advanced the token ledger, and the
        // next operation's manager is seeded from here—a token issued
        // twice is answered with the earlier exchange's retained
        // response instead of running.
        *token = active.manager.counter();
        match progress {
            Err(_) => {
                let _ = events.send(active.event(MobileMeshManagementOutcome::Failed));
                *job = None;
                return;
            }
            Ok(umsh_node_mgmt::Progress::Waiting { .. }) => {
                if let Some(progress) = active.progress() {
                    let _ = events.send(progress);
                }
                return;
            }
            Ok(umsh_node_mgmt::Progress::Done(outcome)) => match active.settle(outcome, now_ms) {
                Some(event) => {
                    let _ = events.send(event);
                    *job = None;
                    return;
                }
                None => {
                    // Another exchange of the same operation. A crawl says
                    // so at every batch boundary, which is the only sign
                    // of life a long read gives before it finishes.
                    let _ = events.send(active.event(MobileMeshManagementOutcome::Progress));
                    continue;
                }
            },
        }
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "the worker owns one end of each channel; a struct would only be unpacked here"
)]
async fn run_worker(
    options: NodeOptions,
    identity: SoftwareIdentity,
    counter_store: SharedCounterStore,
    mut commands: mpsc::Receiver<WorkerCommand>,
    dropped: Arc<Dropped>,
    outbound: NotifyingSender<MobileMeshOutboundFrameRecord>,
    transmit_completions: Arc<BridgeTransmitCompletions>,
    events: NotifyingSender<MobileMeshPingEventRecord>,
    management_events: NotifyingSender<MobileMeshManagementEventRecord>,
    advertisements: NotifyingSender<MobileMeshAdvertisementRecord>,
    peer_heard: Arc<HeardSlot>,
    local_hints: Arc<Slot<Vec<Vec<u8>>>>,
    forward_secret_conversations: Arc<Slot<SecrecyReport>>,
    meet_states: Arc<Slot<MobileMeetStateRecord>>,
    frame_ms: Arc<AtomicU32>,
    chat_events: NotifyingSender<MobileChatWorkerEvent>,
    ready: oneshot::Sender<Result<(), MobileMeshError>>,
) {
    let local_key = *identity.public_key();
    // The MAC takes ownership of the identity below; standalone bundle
    // signing (advertisements, QR bundles) uses this retained clone.
    let signer = identity.clone();
    let (inbound_tx, inbound_rx) = mpsc::channel(INBOUND_DEPTH);
    let worker_completions = transmit_completions.clone();
    let radio = BridgeRadio {
        inbound: inbound_rx,
        outbound,
        completions: transmit_completions,
        frame_ms: frame_ms.clone(),
    };
    let records_store = counter_store.0.clone();
    let mac = MobileMac::new(
        radio,
        CryptoEngine::new(SoftwareAes, SoftwareSha256),
        MobileClock::new(),
        rand::rng(),
        counter_store,
        RepeaterConfig {
            mode: match options.repeater {
                true => RepeaterMode::On,
                false => RepeaterMode::Off,
            },
            ..RepeaterConfig::default()
        },
        OperatingPolicy::default(),
    );
    let NodeOptions {
        kind,
        repeater,
        tap,
    } = options;
    let cell = AsyncRefCell::new(mac);
    let handle = MacHandle::new(&cell);
    let identity_id = match handle.add_identity(identity).await {
        Ok(id) => id,
        Err(_) => {
            let _ = ready.send(Err(MobileMeshError::SessionUnavailable));
            return;
        }
    };
    if handle.load_persisted_counter(identity_id).await.is_err() {
        let _ = ready.send(Err(MobileMeshError::CounterPersistenceFailed));
        return;
    }
    // A stranger's authenticated unicast—an Identity Request reply, a
    // first contact—names its sender with a full 32-byte source key.
    // Auto-registration (unpinned, LRU-evictable) is what lets the MAC
    // verify such a frame at all; without it the reply to our own
    // Discover solicitation is dropped unheard. Device firmware runs
    // with the same setting.
    handle.set_auto_register_full_key_peers(true).await;
    // Which of those senders the identity takes acknowledgment-requested
    // frames from. Everyone, until the app core says otherwise.
    handle.set_sender_admission(Some(&SENDERS)).await;

    let mut host = Host::new(handle);
    let node = host.add_node(identity_id);
    node.set_max_pfs_sessions(MOBILE_PFS_SESSIONS);
    if repeater {
        node.enable_peer_repeaters_responder();
    }
    // The sessions with forward secrecy the previous run held. Their keys
    // went with it, but a peer still using one is told the session is
    // over. Restored before the first pump and the first report of the
    // hints the radio passes up, so no such frame goes unrecognized.
    let kept_records = records_store
        .load_forward_secrecy_records(&local_key)
        .unwrap_or_default();
    node.restore_pfs_session_records(
        &PfsSessionRecord::decode_all(&kept_records),
        Some(unix_seconds()),
    )
    .await;
    // Restoring dropped whatever had run out, so the records are kept again
    // once the pump starts.
    let pfs_records_changed = Rc::new(Cell::new(true));
    // Which peers a session with forward secrecy is held with is taken again
    // whenever one begins, ends, is replaced, or fails to begin.
    let secrecy_changed = Rc::new(Cell::new(true));
    let changed = pfs_records_changed.clone();
    let secrecy = secrecy_changed.clone();
    let pfs_records_subscription = node.on_pfs_records_changed(move || {
        changed.set(true);
        secrecy.set(true);
    });
    let secrecy = secrecy_changed.clone();
    let pfs_established_subscription = node.on_pfs_established(move |_| secrecy.set(true));
    // How each peer's last session ended, or this phone's last request
    // for one failed.
    let mut pfs_book = pfs::PfsBook::default();
    let secrecy = secrecy_changed.clone();
    let mut ended = pfs_book.ended();
    let pfs_ended_subscription = node.on_pfs_ended(move |peer, why| {
        ended(peer, why);
        secrecy.set(true);
    });
    let secrecy = secrecy_changed.clone();
    let mut failed = pfs_book.failed();
    let pfs_failed_subscription = node.on_pfs_failed(move |peer, why| {
        failed(peer, why);
        secrecy.set(true);
    });
    // What this phone currently says about itself. The session starts
    // discoverable with no name and no location; the app pushes the
    // stored preferences via `set_discoverable` and
    // `set_advertised_location` right after install. Held here because
    // the responder profile is rebuilt whole whenever any of it changes,
    // and the advertisement arms read the location at send time.
    let mut discoverable = true;
    let mut responder_name: Option<String> = None;
    let mut advertised_location: Option<NodeLocation> = None;
    // How far what this phone sends may travel; pushed the same way.
    let mut flood_hops = FloodHopSettings::default();
    node.enable_identity_responder_default(identity_profile(
        kind,
        local_key,
        responder_name.as_deref(),
        advertised_location,
    ));
    let mut chat = MobileChatState::new(local_key, chat_seeds());
    let well_known = WellKnownGroups::derive();
    chat.set_well_known(well_known);
    // Registered before every other receive handler: dispatch stops at the
    // first handler that claims a packet, and presence is true of packets
    // that something else goes on to claim. It never claims one itself.
    let peer_heard_events = peer_heard.clone();
    let peer_heard_subscription = node.on_receive(move |packet| {
        // A contact exchange's session keys are nobody's address.
        if packet.payload_type() == PayloadType::Meet {
            return false;
        }
        peer_heard_events.hear(MobileMeshPeerHeardRecord {
            peer_address: packet.from_key().map(|peer| encode_peer_address(&peer)),
            node_hint: packet.from_hint().map(|hint| hint.0.to_vec()),
            source_authenticated: packet.source_authenticated(),
        });
        false
    });
    let tap_subscription = tap.map(|tap| node.on_receive(tap));
    let inbound_text = Rc::new(RefCell::new(Vec::<InboundText>::new()));
    let inbound_text_callback = inbound_text.clone();
    let text_subscription = node.on_receive(move |packet| {
        match node_adapter::inbound_text(packet, &local_key, &well_known) {
            None => false,
            // Claimed so nothing else interprets it, and reported for how
            // far it traveled.
            Some(Inbound::Echo { hop_count }) => {
                let distance = match hop_count {
                    Some(hops) => format!("after {hops} hop(s)"),
                    None => "over a source route".to_string(),
                };
                log::debug!("own multicast relayed back {distance}");
                true
            }
            Some(Inbound::Refused(refusal)) => {
                log::info!("dropped {refusal}");
                false
            }
            Some(Inbound::Text(text)) => {
                inbound_text_callback.borrow_mut().push(text);
                true
            }
        }
    });
    let advertisement_events = advertisements.clone();
    let advertisement_subscription = node.on_receive(move |packet| {
        if packet.payload_type() != PayloadType::NodeIdentity {
            return false;
        }
        // Hint-only sources cannot name a key to verify the bundle's
        // signature against, so they are not surfaced at all.
        let Some(peer) = packet.from_key() else {
            return false;
        };
        // A frame that filled a gap behind its sender's newest may carry
        // details older than those the platform keeps, and the record has no
        // way to say "only fill in what is missing", so it is not surfaced.
        // A first contact is: with no baseline to judge it by, it is as
        // likely the newest as not.
        if packet.acceptance() == Some(umsh_mac::RxAcceptance::Backfilled) {
            return true;
        }
        let _ = advertisement_events.send(MobileMeshAdvertisementRecord {
            peer_address: encode_peer_address(&peer),
            payload: packet.payload().to_vec(),
            source_authenticated: packet.sender_authenticated(),
        });
        true
    });
    // Add Peer's contact exchange, in the order heard; taken by the command
    // loop, which owns the exchange.
    let meeting = RefCell::new(PhoneMeeting::new());
    let heard_meet = Rc::new(RefCell::new(Vec::<HeardMeet>::new()));
    let heard_meet_callback = heard_meet.clone();
    let meet_subscription = node.on_receive(move |packet| {
        if packet.payload_type() != PayloadType::Meet {
            return false;
        }
        if let Some(from) = packet.from_key() {
            heard_meet_callback.borrow_mut().push(HeardMeet {
                from,
                broadcast: packet.packet_family() == umsh_node::PacketFamily::Broadcast,
                rssi: packet.rssi(),
                body: packet.payload().to_vec(),
            });
        }
        true
    });
    // Every device this session has managed, by key. A lane outlives its
    // operations because its token count has to.
    let mut management = BTreeMap::<[u8; 32], ManagementLane<_>>::new();
    let mut chat_queue = TransmitQueue::new(MOBILE_CHAT_TRANSMIT_WINDOW);
    // How each group member was last reached, so an identity request can be
    // routed by evidence rather than flooded at the default budget.
    let mut member_routes = BTreeMap::<(ShortGroupId, [u8; 3]), MemberRoute>::new();
    let pending = Rc::new(RefCell::new(BTreeMap::<[u8; 32], u64>::new()));
    let pong_pending = pending.clone();
    let pong_events = events.clone();
    let pong_subscription = node.on_pong_with_metadata(move |peer, metadata| {
        if let Some(operation_id) = pong_pending.borrow_mut().remove(&peer.0) {
            let _ = pong_events.send(ping_reply_record(operation_id, metadata));
        }
    });
    let timeout_pending = pending.clone();
    let timeout_events = events.clone();
    let timeout_subscription = node.on_ping_timeout(move |peer| {
        if let Some(operation_id) = timeout_pending.borrow_mut().remove(&peer.0) {
            let _ = timeout_events.send(MobileMeshPingEventRecord {
                operation_id,
                outcome: MobileMeshPingOutcome::TimedOut,
                round_trip_milliseconds: None,
                hop_count: None,
                route_hints: Vec::new(),
                trace_signal: Vec::new(),
                rssi_dbm: None,
                snr_centibels: None,
                lqi: None,
                via_route_retry: false,
                trace_truncated: false,
                forward: None,
            });
        }
    });
    // Peer Repeaters pages in flight, by the nonce each ask carried. One
    // subscription for the session's lifetime rather than one per ask: a
    // page that lands after its asker gave up is simply unmatched, and the
    // handler never has to reach into the handler table it is called from.
    let peer_repeater_pages = Rc::new(RefCell::new(
        BTreeMap::<u16, PendingPeerRepeatersPage>::new(),
    ));
    let page_pending = peer_repeater_pages.clone();
    let peer_repeaters_subscription = node.on_mac_command(move |from, command| {
        let umsh_node::OwnedMacCommand::PeerRepeatersResponse { body } = command else {
            return;
        };
        let view = umsh_node::mac_command::PeerRepeatersResponseView::new(body);
        let Some(nonce) = view.nonce() else { return };
        let mut pages = page_pending.borrow_mut();
        // The nonce alone is two bytes of luck; the answer also has to come
        // from the node that was asked.
        match pages.get(&nonce) {
            Some(page) if page.peer == from => {}
            _ => return,
        }
        if let Some(page) = pages.remove(&nonce) {
            let _ = page.response.send(Ok(peer_repeaters_page_record(&view)));
        }
    });
    let _subscriptions = (
        pong_subscription,
        timeout_subscription,
        peer_heard_subscription,
        text_subscription,
        advertisement_subscription,
        meet_subscription,
        peer_repeaters_subscription,
        tap_subscription,
        pfs_records_subscription,
        pfs_established_subscription,
        pfs_ended_subscription,
        pfs_failed_subscription,
    );
    let _ = ready.send(Ok(()));
    // The worker's own deadlines: the contact exchange, management lanes,
    // the chat engine. The node layer's are the pump's.
    let mut service_tick = tokio::time::interval(Duration::from_millis(50));
    service_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    // The worker runs as two sibling loops polled by one outer select.
    //
    // `Radio::transmit` awaits the device's physical TX completion while
    // `MacHandle` holds the coordinator borrow, so the pump must keep being
    // polled while a command arm waits on that borrow—a single select
    // whose arm bodies suspend the task would deadlock: the arm waits on
    // the borrow, and the pump future that owns it is never re-polled to
    // release it. As sibling futures of the outer select, the pump makes
    // progress whenever the command loop is waiting. The pump is never
    // cancelled: it ends only with the session.
    let inbound_ready = tokio::sync::Notify::new();
    let meet_ready = tokio::sync::Notify::new();

    // What the phone answers to besides its own key is every ephemeral
    // identity the MAC holds: sessions with forward secrecy, which begin,
    // end, and lapse in the pump, and the contact exchange's session key.
    // Besides those, it listens for the addresses of sessions a previous
    // run lost, whose peers may still be using them. Each of those checks
    // after running. Reported only on change: a session starts with none.
    let reported_hints = RefCell::new(Vec::<Vec<u8>>::new());
    let report_local_hints = || async {
        let retired = handle.retired_addresses().await;
        let hints: Vec<Vec<u8>> = handle
            .ephemeral_keys()
            .await
            .iter()
            .chain(retired.iter().map(|retired| &retired.address))
            .map(|key| key.hint().0.to_vec())
            .collect();
        let mut reported = reported_hints.borrow_mut();
        if *reported != hints {
            local_hints.set(hints.clone());
            *reported = hints;
        }
    };

    // Persist the frame counters an authenticated send advanced. A failed
    // write is reported and survived rather than ending the worker: it may
    // be a passing storage error, and the MAC already refuses secure sends
    // once the last persisted reservation is used up.
    let persist_counters = || async {
        match handle.service_counter_persistence().await {
            Ok(_) => true,
            Err(error) => {
                log::warn!("frame counter persistence failed: {error}");
                false
            }
        }
    };

    // Kept whenever they change; a write that fails is tried again on the
    // next pass.
    let keep_pfs_records = || async {
        if !pfs_records_changed.replace(false) {
            return;
        }
        let records = node.pfs_session_records(Some(unix_seconds())).await;
        if records_store
            .keep_forward_secrecy_records(&local_key, &PfsSessionRecord::encode_all(&records))
            .is_err()
        {
            pfs_records_changed.set(true);
        }
    };
    report_local_hints().await;

    let pump_loop = host.run_with(async || {
        keep_pfs_records().await;
        report_local_hints().await;
        if !inbound_text.borrow().is_empty() {
            inbound_ready.notify_one();
        }
        if !heard_meet.borrow().is_empty() {
            meet_ready.notify_one();
        }
    });

    let command_loop = async {
        // The revision of the accepted senders the chat engine was last
        // given; see `senders`.
        let mut standing_seen = 0;
        loop {
            if let Some((seen, accepted)) = SENDERS.accepted_since(&local_key, standing_seen) {
                standing_seen = seen;
                chat.facade.set_accepted(accepted, handle.now_ms().await);
            }
            tokio::select! {
                biased;
                () = worker_completions.failure_declared() => {
                    let now_ms = handle.now_ms().await;
                    for receipt in chat_queue.fail_all(&mut chat.facade, now_ms) {
                        let _ = handle.cancel_pending_ack(identity_id, receipt).await;
                    }
                    publish_chat_drain(chat.drain(), &mut chat_queue, &chat_events);
                    // Every frame the failure covered is now cancelled; new
                    // transmissions may reach the platform again.
                    worker_completions.clear_poison();
                }
                command = commands.recv() => {
                    match command {
                        Some(WorkerCommand::RegisterPeers { peers, response }) => {
                            let mut result = Ok(());
                            for (peer, mobile) in peers {
                                if node.peer(peer).await.is_err() {
                                    result = Err(MobileMeshError::SendFailed);
                                    break;
                                }
                                node.set_peer_mobile(&peer, mobile).await;
                            }
                            let _ = response.send(result);
                        }
                        Some(WorkerCommand::ExportHostPeerKeys { peers, response }) => {
                            let mut entries = Vec::with_capacity(peers.len());
                            let mut result = Ok(());
                            for peer in &peers {
                                match node.pairwise_keys_for_peer(peer).await {
                                    Some(keys) => entries.push(HostPeerKeyEntryRecord {
                                        public_key: peer.0.to_vec(),
                                        k_enc: keys.k_enc.to_vec(),
                                        k_mic: keys.k_mic.to_vec(),
                                    }),
                                    None => {
                                        result = Err(MobileMeshError::SendFailed);
                                        break;
                                    }
                                }
                            }
                            let _ = response.send(result.map(|()| entries));
                        }
                        Some(WorkerCommand::RemovePeers { peers, response }) => {
                            for peer in peers {
                                // Not-found is success: the peer is absent
                                // either way.
                                let _ = node.remove_peer(&peer).await;
                            }
                            let _ = response.send(Ok(()));
                        }
                        Some(WorkerCommand::RegisterGroups { groups, response }) => {
                            let mut result = Ok(());
                            for (key, max_flood_hops, region_code) in groups {
                                // Public and private groups are the same
                                // thing here: the app already holds the
                                // key either way.
                                if node.join(&umsh_node::Group::private(key, "")).await.is_err() {
                                    result = Err(MobileMeshError::GroupCapacity);
                                    break;
                                }
                                chat.facade.groups_mut().register(
                                    crate::derive_short_group_id(&key),
                                    key,
                                    max_flood_hops,
                                    region_code,
                                );
                            }
                            let _ = response.send(result);
                        }
                        Some(WorkerCommand::RemoveGroupsByShortId { short_ids, response }) => {
                            for short_id in short_ids {
                                // Not held is success, as for peers. Only
                                // a registered group is joined.
                                let Some(key) = chat.facade.groups().key(&short_id) else {
                                    continue;
                                };
                                let _ = node.leave(&umsh_node::Group::private(key, "")).await;
                                chat.facade.groups_mut().remove(&short_id);
                            }
                            let _ = response.send(Ok(()));
                        }
                        Some(WorkerCommand::Ping { operation_id, peer, path }) => {
                            // A new ping to a peer replaces the one still
                            // waiting on it, as the node does: nothing more
                            // will be reported of the old one, so its
                            // operation ends here.
                            if let Some(replaced) = pending.borrow_mut().remove(&peer.0) {
                                emit_ping_outcome(&events, replaced, MobileMeshPingOutcome::Canceled);
                            }
                            // A trace records the path and what each hop of
                            // it cost. A ping that reports only a round-trip
                            // time says a link is bad without saying where.
                            let options = match &path {
                                None => Ok(with_flood_reach(SendOptions::default(), flood_hops.default_hops)
                                    .with_trace()),
                                Some((route, slack)) => {
                                    explicit_route_options(SendOptions::default(), route, *slack)
                                }
                            }
                            .map(|options| {
                                options
                                    .with_trace()
                                    .with_mic_size(umsh_node::PING_MIC_SIZE)
                            });
                            // The usual ping asks the peer how it went out.
                            // A ping down an explicit path does not: a report
                            // would teach the route it only tests.
                            let result = match (options, node.peer(peer).await) {
                                (Ok(options), Ok(connection)) => if path.is_none() {
                                    connection.ping_with_report(6, &options).await
                                } else {
                                    connection.ping(6, &options).await
                                }
                                .map(|_| ())
                                .map_err(|_| MobileMeshError::SendFailed),
                                _ => Err(MobileMeshError::SendFailed),
                            };
                            if result.is_ok() {
                                pending.borrow_mut().insert(peer.0, operation_id);
                                // This write is caused by a real authenticated send. It is
                                // deliberately not performed during startup. Do not move it
                                // into session construction: reboot loops must remain read-only.
                                if !persist_counters().await {
                                    // Reported as failed, so a late reply must
                                    // not report it again as answered.
                                    pending.borrow_mut().remove(&peer.0);
                                    emit_ping_failure(&events, operation_id);
                                }
                            }
                            if result.is_err() {
                                emit_ping_failure(&events, operation_id);
                            }
                        }
                        Some(WorkerCommand::Manage { operation_id, peer, request }) => {
                            let lane = management.entry(peer.0).or_insert_with(ManagementLane::new);
                            lane.waiting.push_back((operation_id, request));
                            let now_ms = handle.now_ms().await;
                            drive_management(
                                &node,
                                peer,
                                lane,
                                now_ms,
                                flood_hops.default_hops,
                                &management_events,
                            )
                            .await;
                            persist_counters().await;
                        }
                        Some(WorkerCommand::CancelManagement { operation_id }) => {
                            let Some(peer) =
                                cancel_management(&mut management, operation_id, &management_events)
                                    .await
                            else {
                                continue;
                            };
                            // What waited behind the canceled operation
                            // goes now rather than at the next tick.
                            if let Some(lane) = management.get_mut(&peer.0) {
                                let now_ms = handle.now_ms().await;
                                drive_management(
                                    &node,
                                    peer,
                                    lane,
                                    now_ms,
                                    flood_hops.default_hops,
                                    &management_events,
                                )
                                .await;
                            }
                            persist_counters().await;
                        }
                        Some(WorkerCommand::Advertise { name, timestamp, scheduled, response }) => {
                            // Signed, so a listener can trust what it says
                            // of this phone; full source, so it can check
                            // the signature without already holding the key.
                            let options = SendOptions::default().with_full_source().with_signature();
                            let options = if scheduled {
                                // No flood budget and no trace: a
                                // restatement on a timer belongs to the
                                // neighbors who can hear it.
                                options.no_flood()
                            } else {
                                // Somebody asked, so it travels as far as
                                // anything else they send. Trace route so a
                                // listener learns a path back to this phone
                                // from the same frame, and trace signal so
                                // it learns what that path costs—the two
                                // pair entry for entry.
                                with_flood_reach(options, flood_hops.default_hops).with_trace()
                            };
                            let result = match node
                                .payload_capacity(SendDestination::Broadcast, &options)
                                .await
                            {
                                Ok(capacity) => match advertisement_payload(
                                    kind,
                                    name.as_deref(),
                                    timestamp,
                                    advertised_location,
                                    capacity,
                                ) {
                                    Ok(frame) => node
                                        .send_all(&frame, &options)
                                        .await
                                        .map(|_| ())
                                        .map_err(|_| MobileMeshError::SendFailed),
                                    Err(error) => Err(error),
                                },
                                Err(_) => Err(MobileMeshError::SendFailed),
                            };
                            let result = if result.is_ok() && !persist_counters().await {
                                Err(MobileMeshError::SendFailed)
                            } else {
                                result
                            };
                            let _ = response.send(result);
                        }
                        Some(WorkerCommand::SendResponse {
                            to,
                            group,
                            ack_mic,
                            payload,
                            response,
                        }) => {
                            let options = SendOptions {
                                ack_mic,
                                ..SendOptions::default()
                            };
                            let result = match node
                                .send_response(&to, group, &payload, options)
                                .await
                            {
                                Ok(_) if persist_counters().await => Ok(()),
                                _ => Err(MobileMeshError::SendFailed),
                            };
                            let _ = response.send(result);
                        }
                        Some(WorkerCommand::Beacon { response }) => {
                            // Trace route to learn the path, trace signal to
                            // learn what that path costs.
                            let result = node
                                .send_all(
                                    &[],
                                    &with_flood_reach(
                                        SendOptions::default(),
                                        flood_hops.beacon_hops,
                                    )
                                    .with_trace(),
                                )
                                .await
                                .map(|_| ())
                                .map_err(|_| MobileMeshError::SendFailed);
                            let result = if result.is_ok() && !persist_counters().await {
                                Err(MobileMeshError::SendFailed)
                            } else {
                                result
                            };
                            let _ = response.send(result);
                        }
                        Some(WorkerCommand::SignIdentityBundle { name, timestamp, response }) => {
                            // Never the location: this bundle outlives the
                            // moment—pasted into messages, printed as a
                            // QR—and a position frozen into it goes
                            // stale and then travels wherever it does.
                            let result = build_signed_identity_bundle(
                                &signer,
                                kind,
                                name.as_deref(),
                                timestamp,
                                None,
                            )
                            .await;
                            let _ = response.send(result);
                        }
                        Some(WorkerCommand::RequestIdentity { peer, response }) => {
                            let result = match node.peer(peer).await {
                                Ok(connection) => connection
                                    .request_identity(
                                        &with_flood_reach(
                                            SendOptions::default(),
                                            flood_hops.default_hops,
                                        )
                                        .with_ack_requested(false),
                                    )
                                    .await
                                    .map(|_| ())
                                    .map_err(|_| MobileMeshError::SendFailed),
                                Err(_) => Err(MobileMeshError::SendFailed),
                            };
                            // A real authenticated send advances the frame counter;
                            // persist it before acknowledging, as the ping/advertise
                            // paths do.
                            let result = if result.is_ok() && !persist_counters().await {
                                Err(MobileMeshError::SendFailed)
                            } else {
                                result
                            };
                            let _ = response.send(result);
                        }
                        Some(WorkerCommand::RequestIdentityByHint {
                            conversation_address,
                            hint,
                            response,
                        }) => {
                            let group = chat
                                .parse_conversation_address(&conversation_address)
                                .and_then(|conversation| match conversation {
                                    ConversationKey::GroupChat { group } => Some(group),
                                    _ => None,
                                });
                            let result = match group {
                                Some(group) => {
                                    let route = member_routes.get(&(group, hint.0)).cloned();
                                    let reach = node_adapter::group_reach(
                                        chat.groups(),
                                        &well_known,
                                        &group,
                                        flood_hops.default_hops,
                                    );
                                    request_identity_over_group(
                                        &node,
                                        chat.groups(),
                                        &well_known,
                                        group,
                                        hint,
                                        route,
                                        reach,
                                    )
                                    .await
                                }
                                None => Err(MobileMeshError::UnknownConversation),
                            };
                            let result = if result.is_ok() && !persist_counters().await {
                                Err(MobileMeshError::SendFailed)
                            } else {
                                result
                            };
                            let _ = response.send(result);
                        }
                        Some(WorkerCommand::PeerRepeatersPage { peer, cursor, source_route, response }) => {
                            // The ask leaves here; the answer is matched by the
                            // session-long subscription and the deadline by
                            // the tick, so this arm never waits and the
                            // commands behind it are not held against a
                            // repeater's silence.
                            let connection = match node.peer(peer).await {
                                Ok(connection) => connection,
                                Err(_) => {
                                    let _ = response.send(Err(MobileMeshError::InvalidPeer));
                                    continue;
                                }
                            };
                            // Borrowed per draw, never across the await: the
                            // pump is a sibling future and its dispatch may
                            // reach for this map while randomness is fetched.
                            let nonce = loop {
                                let mut nonce_bytes = [0u8; 2];
                                handle.fill_random(&mut nonce_bytes).await;
                                let nonce = u16::from_be_bytes(nonce_bytes);
                                if !peer_repeater_pages.borrow().contains_key(&nonce) {
                                    break nonce;
                                }
                            };
                            // Traced either way: the page comes back along
                            // whatever route the repeater holds to this
                            // phone, and a trace is what offers it a better
                            // one—or a replacement for one a Route Retry has
                            // left in doubt. Unrouted, it reaches as far as
                            // anything else asked for.
                            let options = if source_route.is_empty() {
                                Ok(with_flood_reach(
                                    SendOptions::default(),
                                    flood_hops.default_hops,
                                )
                                .with_trace())
                            } else {
                                explicit_route_options(SendOptions::default(), &source_route, 0)
                            };
                            let options = match options {
                                Ok(options) => options,
                                Err(error) => {
                                    let _ = response.send(Err(error));
                                    continue;
                                }
                            };
                            let sent = connection
                                .request_peer_repeaters(nonce, cursor.as_deref(), &options)
                                .await;
                            if sent.is_err() {
                                let _ = response.send(Err(MobileMeshError::SendFailed));
                                continue;
                            }
                            let reach = if source_route.is_empty() {
                                flood_hops.default_hops
                            } else {
                                u8::try_from(source_route.len()).unwrap_or(u8::MAX)
                            };
                            let wait_ms = handle
                                .acknowledged_answer_wait_ms(peer_repeaters_page_forwards(reach))
                                .await
                                .max(
                                    u64::try_from(PEER_REPEATERS_PAGE_MIN_WAIT.as_millis())
                                        .unwrap_or(u64::MAX),
                                );
                            let deadline_ms = handle.now_ms().await + wait_ms;
                            peer_repeater_pages.borrow_mut().insert(
                                nonce,
                                PendingPeerRepeatersPage {
                                    peer,
                                    deadline_ms,
                                    response,
                                },
                            );
                            // A real authenticated send advances the frame
                            // counter; persist it as the ping path does.
                            if !persist_counters().await
                                && let Some(page) = peer_repeater_pages.borrow_mut().remove(&nonce)
                            {
                                let _ = page.response.send(Err(MobileMeshError::SendFailed));
                            }
                        }
                        Some(WorkerCommand::SetChatDisplayName { name, response }) => {
                            chat.facade.set_local_handle(&name);
                            let _ = response.send(());
                        }
                        Some(WorkerCommand::SetFloodHops { settings, response }) => {
                            flood_hops = settings;
                            let _ = response.send(());
                        }
                        Some(WorkerCommand::AutomaticSecrecy { peers, response }) => {
                            if chat.automatic_secrecy(peers) {
                                secrecy_changed.set(true);
                                refresh_secrecy(
                                    &node,
                                    &mut chat,
                                    &mut pfs_book,
                                    &secrecy_changed,
                                    &forward_secret_conversations,
                                )
                                .await;
                            }
                            let _ = response.send(());
                        }
                        Some(WorkerCommand::StartSecrecy { peer, response }) => {
                            match chat
                                .start_secrecy(&mut chat_queue, &node, peer, flood_hops.default_hops)
                                .await
                            {
                                // A request spends a frame counter, as a frame does.
                                Ok(true) => {
                                    persist_counters().await;
                                }
                                Ok(false) => {}
                                Err(why) => pfs_book.note_failure(&peer, why),
                            }
                            secrecy_changed.set(true);
                            refresh_secrecy(
                                &node,
                                &mut chat,
                                &mut pfs_book,
                                &secrecy_changed,
                                &forward_secret_conversations,
                            )
                            .await;
                            let _ = response.send(());
                        }
                        Some(WorkerCommand::EndSecrecy { peer, response }) => {
                            let phase = node.pfs_view(&peer).await.phase;
                            if phase != umsh_node::PfsPhase::None {
                                if matches!(phase, umsh_node::PfsPhase::Active { .. }) {
                                    pfs_book.note(&peer, MobilePfsOutcome::EndedHere);
                                }
                                let now_ms = handle.now_ms().await;
                                chat.end_secrecy(
                                    &mut chat_queue,
                                    &node,
                                    peer,
                                    flood_hops.default_hops,
                                    now_ms,
                                )
                                .await;
                                publish_chat_drain(chat.drain(), &mut chat_queue, &chat_events);
                                persist_counters().await;
                            }
                            secrecy_changed.set(true);
                            refresh_secrecy(
                                &node,
                                &mut chat,
                                &mut pfs_book,
                                &secrecy_changed,
                                &forward_secret_conversations,
                            )
                            .await;
                            let _ = response.send(());
                        }
                        Some(WorkerCommand::SetDiscoverable { enabled, name, response }) => {
                            discoverable = enabled;
                            responder_name = name;
                            if discoverable {
                                node.enable_identity_responder_default(identity_profile(
                                    kind,
                                    local_key,
                                    responder_name.as_deref(),
                                    advertised_location,
                                ));
                            } else {
                                node.disable_identity_responder();
                            }
                            let _ = response.send(());
                        }
                        Some(WorkerCommand::SetAdvertisedLocation { location, response }) => {
                            advertised_location = location;
                            // The installed profile is a copy, so a live
                            // responder is reinstalled to serve the new
                            // position. Not discoverable means not
                            // installed—nothing to refresh.
                            if discoverable {
                                node.enable_identity_responder_default(identity_profile(
                                    kind,
                                    local_key,
                                    responder_name.as_deref(),
                                    advertised_location,
                                ));
                            }
                            let _ = response.send(());
                        }
                        Some(WorkerCommand::DiscoverIdentities {
                            role_code,
                            capability_bits,
                            node_hint,
                            source_route,
                            response,
                        }) => {
                            let result = async {
                                let route = repeater_hints(&source_route)?;
                                let capabilities =
                                    capability_bits.map(NodeCapabilities::from_bits_truncate);
                                let filter = umsh_node::IdentityFilter {
                                    hint_prefix: node_hint.as_deref(),
                                    role: role_code.map(NodeRole::from_byte),
                                    capabilities,
                                };
                                node.request_identities(&filter, &route)
                                    .await
                                    .map(|_| ())
                                    .map_err(|_| MobileMeshError::SendFailed)
                            }
                            .await;
                            // The ask went; only its counters were not saved.
                            let result = if result.is_ok() && !persist_counters().await {
                                Err(MobileMeshError::CounterPersistenceFailed)
                            } else {
                                result
                            };
                            let _ = response.send(result);
                        }
                        Some(WorkerCommand::PeerRoute { peer, response }) => {
                            let _ = response.send(node.peer_route_status(&peer).await.into());
                        }
                        Some(WorkerCommand::ClearPeerRoute { peer, response }) => {
                            let _ = response.send(node.clear_peer_route(&peer).await);
                        }
                        Some(WorkerCommand::HoldPeerRoute { peer, route, flood_hops, hold_ms, response }) => {
                            // A route chosen for a peer is a reason to keep
                            // it registered, the way a conversation is.
                            let held = node.peer(peer).await.is_ok()
                                && node.hold_peer_route(&peer, route, flood_hops, hold_ms).await;
                            let _ = response.send(held);
                        }
                        Some(WorkerCommand::AdoptLearnedPeerRoute { peer, response }) => {
                            let _ = response.send(node.adopt_learned_peer_route(&peer).await);
                        }
                        Some(WorkerCommand::RestoreChat { checkpoints, response }) => {
                            chat.restore(&checkpoints, handle.now_ms().await);
                            let _ = response.send(());
                        }
                        Some(WorkerCommand::ComposeChat {
                            conversation_address,
                            client_token,
                            request,
                            response,
                        }) => {
                            // Rejecting a persisted batch rebuilds the reducer from
                            // durable checkpoints. Keep that recovery operation
                            // unambiguous by allowing only one uncommitted compose.
                            let conversation =
                                chat.parse_conversation_address(&conversation_address);
                            let result = if chat.has_pending_batch() {
                                Err(MobileMeshError::OperationInProgress)
                            } else if let Some(conversation) = conversation {
                                let budget = chat_budget(
                                    &node,
                                    chat.facade.groups(),
                                    &chat_policy(flood_hops, well_known),
                                    Some(conversation),
                                )
                                .await;
                                // What the message goes under is decided as
                                // it is composed.
                                refresh_secrecy(
                                    &node,
                                    &mut chat,
                                    &mut pfs_book,
                                    &secrecy_changed,
                                    &forward_secret_conversations,
                                )
                                .await;
                                let now_ms = handle.now_ms().await;
                                let composed = match &request {
                                    ChatComposeRequest::Typed {
                                        text,
                                        forward_secret,
                                    } => chat.compose_typed(
                                        conversation,
                                        client_token,
                                        text,
                                        *forward_secret,
                                        budget,
                                        now_ms,
                                    ),
                                    ChatComposeRequest::Status { body } => chat.compose_status(
                                        conversation,
                                        client_token,
                                        body,
                                        budget,
                                        now_ms,
                                    ),
                                    ChatComposeRequest::Text { body } => chat.compose_text(
                                        conversation,
                                        client_token,
                                        body,
                                        budget,
                                        now_ms,
                                    ),
                                    ChatComposeRequest::Again {
                                        body,
                                        status,
                                        forward_secret,
                                    } => chat.compose_again(
                                        conversation,
                                        client_token,
                                        body,
                                        *status,
                                        *forward_secret,
                                        budget,
                                        now_ms,
                                    ),
                                    ChatComposeRequest::Edit { original, body } => chat.compose_edit(
                                        conversation,
                                        client_token,
                                        original,
                                        body,
                                        budget,
                                        now_ms,
                                    ),
                                    ChatComposeRequest::Delete { original } => chat.compose_delete(
                                        conversation,
                                        client_token,
                                        original,
                                        budget,
                                        now_ms,
                                    ),
                                    ChatComposeRequest::Reaction { target, body } => chat
                                        .compose_reaction(
                                            conversation,
                                            client_token,
                                            target,
                                            body,
                                            budget,
                                            now_ms,
                                        ),
                                    ChatComposeRequest::Reply {
                                        target,
                                        body,
                                        forward_secret,
                                    } => chat.compose_reply(
                                        conversation,
                                        client_token,
                                        target,
                                        body,
                                        *forward_secret,
                                        budget,
                                        now_ms,
                                    ),
                                };
                                match composed {
                                    Ok(composed) => {
                                        for delivery in composed.deliveries {
                                            let _ = chat_events.send(
                                                MobileChatWorkerEvent::Delivery(delivery),
                                            );
                                        }
                                        Ok(composed.record)
                                    }
                                    Err(ComposeFailure::Pending) => {
                                        Err(MobileMeshError::OperationInProgress)
                                    }
                                    Err(ComposeFailure::Refused) => {
                                        Err(MobileMeshError::ChatComposeFailed)
                                    }
                                }
                            } else {
                                // Either the address is malformed, or it names
                                // a group this session does not hold a key
                                // for—from here those are the same thing.
                                Err(MobileMeshError::UnknownConversation)
                            };
                            let _ = response.send(result);
                        }
                        Some(WorkerCommand::ResendChat {
                            conversation_address,
                            original,
                            frames,
                            forward_secret,
                            response,
                        }) => {
                            let result = match chat
                                .parse_conversation_address(&conversation_address)
                            {
                                None => Err(MobileMeshError::UnknownConversation),
                                Some(conversation) => {
                                    let now_ms = handle.now_ms().await;
                                    match chat.resend(
                                        conversation,
                                        &original,
                                        &frames,
                                        forward_secret,
                                        now_ms,
                                    ) {
                                        Err(NotInPlace) => {
                                            Err(MobileMeshError::ChatResendNotInPlace)
                                        }
                                        Ok(resent) => {
                                            // Ahead of any word of its frames.
                                            let _ = chat_events
                                                .send(MobileChatWorkerEvent::Resent(resent));
                                            publish_chat_drain(
                                                chat.drain(),
                                                &mut chat_queue,
                                                &chat_events,
                                            );
                                            let sent = pump_chat(
                                                &node,
                                                &mut chat,
                                                &mut chat_queue,
                                                &chat_policy(flood_hops, well_known),
                                                &chat_events,
                                                now_ms,
                                            )
                                            .await;
                                            if sent > 0 && !persist_counters().await {
                                                Err(MobileMeshError::CounterPersistenceFailed)
                                            } else {
                                                Ok(())
                                            }
                                        }
                                    }
                                }
                            };
                            let _ = response.send(result);
                        }
                        Some(WorkerCommand::CommitChatBatch { batch_id, response }) => {
                            let result = match chat.commit(batch_id) {
                                Some(outbound) => {
                                    let now_ms = handle.now_ms().await;
                                    chat_queue.enqueue(outbound);
                                    let sent = pump_chat(
                                        &node,
                                        &mut chat,
                                        &mut chat_queue,
                                        &chat_policy(flood_hops, well_known),
                                        &chat_events,
                                        now_ms,
                                    )
                                    .await;
                                    if sent > 0 && !persist_counters().await {
                                        Err(MobileMeshError::CounterPersistenceFailed)
                                    } else {
                                        Ok(())
                                    }
                                }
                                None => Err(MobileMeshError::ChatBatchMissing),
                            };
                            let _ = response.send(result);
                        }
                        Some(WorkerCommand::RejectChatBatch {
                            batch_id,
                            checkpoints,
                            response,
                        }) => {
                            let now_ms = handle.now_ms().await;
                            let result =
                                match chat.reject(batch_id, &checkpoints, chat_seeds(), now_ms) {
                                    Some(drain) => {
                                        publish_chat_drain(drain, &mut chat_queue, &chat_events);
                                        Ok(())
                                    }
                                    None => Err(MobileMeshError::ChatBatchMissing),
                                };
                            let _ = response.send(result);
                        }
                        Some(WorkerCommand::ChatArchiveResult {
                            request_id,
                            kind,
                            payload,
                        }) => {
                            let budget = chat_budget(
                                &node,
                                chat.facade.groups(),
                                &chat_policy(flood_hops, well_known),
                                chat.facade.lookup_conversation(request_id),
                            )
                            .await;
                            let now_ms = handle.now_ms().await;
                            let result = match kind {
                                MobileChatArchiveResultKind::Found => {
                                    ArchiveResult::Found { payload: &payload }
                                }
                                MobileChatArchiveResultKind::Deleted => ArchiveResult::Deleted,
                                MobileChatArchiveResultKind::Evicted => ArchiveResult::Evicted,
                                MobileChatArchiveResultKind::Unknown => ArchiveResult::Unknown,
                            };
                            chat.facade
                                .archive_result_within(request_id, result, budget, now_ms);
                            publish_chat_drain(chat.drain(), &mut chat_queue, &chat_events);
                            let sent = pump_chat(
                                &node,
                                &mut chat,
                                &mut chat_queue,
                                &chat_policy(flood_hops, well_known),
                                &chat_events,
                                now_ms,
                            )
                            .await;
                            if sent > 0 {
                                persist_counters().await;
                            }
                        }
                        Some(WorkerCommand::RequestChatRepair {
                            session_id,
                            message,
                            response,
                        }) => {
                            let now_ms = handle.now_ms().await;
                            let asked = chat
                                .facade
                                .request_repair(session_id, MessageHandle(message), now_ms)
                                .is_ok();
                            // Sent now rather than on the next timer.
                            chat.facade.tick(now_ms);
                            publish_chat_drain(chat.drain(), &mut chat_queue, &chat_events);
                            let sent = pump_chat(
                                &node,
                                &mut chat,
                                &mut chat_queue,
                                &chat_policy(flood_hops, well_known),
                                &chat_events,
                                now_ms,
                            )
                            .await;
                            if sent > 0 {
                                persist_counters().await;
                            }
                            let _ = response.send(asked);
                        }
                        Some(WorkerCommand::RequestChatParts { partial, response }) => {
                            let now_ms = handle.now_ms().await;
                            let asked = chat.request_parts(&partial, now_ms);
                            // Stored ahead of anything said under the new
                            // handle, so the answers revise the row asked
                            // about.
                            if let Some((session_id, handle)) = asked
                                && (session_id.to_string(), handle)
                                    != (partial.stored_session_id.clone(), partial.handle)
                            {
                                let _ = chat_events.send(MobileChatWorkerEvent::Aliased(
                                    MobileChatAliasRecord {
                                        session_id,
                                        handle,
                                        target_session_id: partial.stored_session_id.clone(),
                                        target_handle: partial.handle,
                                    },
                                ));
                            }
                            if let Some((session_id, handle)) = asked {
                                let _ = chat_events.send(MobileChatWorkerEvent::PartsRequest(
                                    MobileChatPartsRequestRecord {
                                        session_id,
                                        handle,
                                        state: MobileChatPartsRequestState::Asked,
                                    },
                                ));
                            }
                            // Sent now rather than on the next timer.
                            chat.facade.tick(now_ms);
                            publish_chat_drain(chat.drain(), &mut chat_queue, &chat_events);
                            let sent = pump_chat(
                                &node,
                                &mut chat,
                                &mut chat_queue,
                                &chat_policy(flood_hops, well_known),
                                &chat_events,
                                now_ms,
                            )
                            .await;
                            if sent > 0 {
                                persist_counters().await;
                            }
                            let _ = response.send(asked);
                        }
                        Some(WorkerCommand::Receive(record)) => {
                            // A radio that cannot keep up loses frames, as
                            // it would over the air.
                            if let Err(mpsc::error::TrySendError::Full(_)) =
                                inbound_tx.try_send(InboundFrame { record })
                            {
                                dropped.count(Dropped::INBOUND);
                            }
                        }
                        Some(WorkerCommand::Meet { request, response }) => {
                            let now_ms = handle.now_ms().await;
                            let taken = match request {
                                MeetRequest::Open { model } => {
                                    let frame_ms = frame_ms.load(Ordering::Relaxed);
                                    meeting.borrow_mut().open(now_ms, model, local_key, frame_ms);
                                    true
                                }
                                MeetRequest::Close => {
                                    meeting
                                        .borrow_mut()
                                        .with(|meeting, changed| {
                                            meeting.close(now_ms, changed);
                                            None
                                        });
                                    true
                                }
                                MeetRequest::Ask { device } => {
                                    let mut asked = false;
                                    meeting.borrow_mut().with(|meeting, changed| {
                                        asked = meeting.ask(now_ms, device, changed);
                                        None
                                    });
                                    asked
                                }
                                MeetRequest::Decline { device } => {
                                    let mut declined = false;
                                    meeting.borrow_mut().with(|meeting, changed| {
                                        declined = meeting.decline(now_ms, device, changed);
                                        None
                                    });
                                    declined
                                }
                                MeetRequest::Withdraw => {
                                    let mut withdrawn = false;
                                    meeting.borrow_mut().with(|meeting, changed| {
                                        withdrawn = meeting.withdraw(now_ms, changed);
                                        None
                                    });
                                    withdrawn
                                }
                                MeetRequest::Confirm { same: false } => {
                                    meeting.borrow_mut().with(|meeting, changed| {
                                        meeting.different(now_ms, changed);
                                        None
                                    });
                                    true
                                }
                                MeetRequest::Confirm { same: true } => {
                                    let comparing = meeting.borrow().meeting.comparing();
                                    if comparing {
                                        // Signed now, so the time it names is
                                        // when it was handed over. Never the
                                        // location, as for the QR bundle.
                                        match build_signed_identity_bundle(
                                            &signer,
                                            kind,
                                            responder_name.as_deref(),
                                            Some(unix_seconds()),
                                            None,
                                        )
                                        .await
                                        {
                                            Ok(identity) => {
                                                let now_ms = handle.now_ms().await;
                                                meeting.borrow_mut().with(|meeting, changed| {
                                                    meeting.same(now_ms, &identity, changed)
                                                });
                                            }
                                            Err(_) => {
                                                meeting.borrow_mut().with(|meeting, changed| {
                                                    meeting.cancel(now_ms, changed);
                                                    None
                                                });
                                            }
                                        }
                                    }
                                    comparing
                                }
                                MeetRequest::Cancel => {
                                    meeting.borrow_mut().with(|meeting, changed| {
                                        meeting.cancel(now_ms, changed);
                                        None
                                    });
                                    true
                                }
                            };
                            drive_meet(&meeting, &node, now_ms, &meet_states).await;
                            report_local_hints().await;
                            let _ = response.send(taken);
                        }
                        Some(WorkerCommand::Shutdown) | None => return,
                    }
                }
                _ = meet_ready.notified() => {
                    let heard = heard_meet.borrow_mut().drain(..).collect::<Vec<_>>();
                    let now_ms = handle.now_ms().await;
                    for frame in heard {
                        meeting.borrow_mut().with(|meeting, changed| {
                            meeting.hear(
                                now_ms,
                                frame.from,
                                frame.broadcast,
                                frame.rssi,
                                &frame.body,
                                changed,
                            )
                        });
                    }
                    drive_meet(&meeting, &node, now_ms, &meet_states).await;
                    report_local_hints().await;
                }
                _ = inbound_ready.notified() => {
                    let received = inbound_text.borrow_mut().drain(..).collect::<Vec<_>>();
                    for text in received {
                        let received_at_ms = match text.received_at_ms {
                            Some(value) => value,
                            None => handle.now_ms().await,
                        };
                        // A group left since the frame was copied out
                        // takes no more traffic.
                        let Some(source) = text.source(chat.groups()) else {
                            continue;
                        };
                        let rx = rx_record(&text.rx);
                        if let TextSource::GroupChat { group, hint, .. } = source {
                            remember_member_route(&mut member_routes, group, hint, &rx);
                        }
                        // Text that requested no acknowledgment, from a
                        // sender the identity refuses, goes no further. A
                        // Group Chat's never does.
                        if let TextSource::Direct { peer } | TextSource::GroupDirect { peer, .. } =
                            source
                            && SENDERS.declines_text(&local_key, &peer, text.rx.ack_requested)
                        {
                            log::debug!("dropped text from a sender not accepted");
                            continue;
                        }
                        if let Some((seen, accepted)) =
                            SENDERS.accepted_since(&local_key, standing_seen)
                        {
                            standing_seen = seen;
                            chat.facade.set_accepted(accepted, handle.now_ms().await);
                        }
                        let _ = chat.facade.receive(source, &text.payload, received_at_ms);
                        let mut drain = chat.drain();
                        // This drain belongs to exactly one frame, so the
                        // records it produced are the ones that frame caused.
                        attach_rx_metadata(&mut drain.mutations, &rx);
                        publish_chat_drain(drain, &mut chat_queue, &chat_events);
                        let sent = pump_chat(
                            &node,
                            &mut chat,
                            &mut chat_queue,
                            &chat_policy(flood_hops, well_known),
                            &chat_events,
                            received_at_ms,
                        )
                        .await;
                        if sent > 0 {
                            persist_counters().await;
                        }
                    }
                }
                _ = service_tick.tick() => {
                    keep_pfs_records().await;
                    report_local_hints().await;
                    refresh_secrecy(
                        &node,
                        &mut chat,
                        &mut pfs_book,
                        &secrecy_changed,
                        &forward_secret_conversations,
                    )
                    .await;
                    let now_ms = handle.now_ms().await;
                    if meeting.borrow().meeting.is_open() {
                        meeting.borrow_mut().with(|meeting, changed| meeting.tick(now_ms, changed));
                        drive_meet(&meeting, &node, now_ms, &meet_states).await;
                    }
                    service_peer_repeater_pages(&peer_repeater_pages, now_ms);
                    if management.values().any(|lane| lane.active.is_some()) {
                        // Retries, cursor continuations, the batches of a
                        // crawl, and the next operation in each device's
                        // queue all leave on this tick. Persistence is
                        // serviced alongside because each of those is a
                        // real authenticated send.
                        for (key, lane) in management.iter_mut() {
                            if lane.active.is_some() {
                                drive_management(
                                    &node,
                                    PublicKey(*key),
                                    lane,
                                    now_ms,
                                    flood_hops.default_hops,
                                    &management_events,
                                )
                                .await;
                            }
                        }
                        persist_counters().await;
                    }
                    chat.facade.tick(now_ms);
                    for stall in chat_queue.service(&mut chat.facade, now_ms) {
                        log::warn!(
                            "transmission {} has not left the radio after {}s \
                             ({}/{} window slots used, {} more waiting)",
                            stall.transmission_id,
                            stall.waited_ms / 1000,
                            stall.occupied,
                            stall.window,
                            stall.pending,
                        );
                    }
                    publish_chat_drain(chat.drain(), &mut chat_queue, &chat_events);
                    let sent = pump_chat(
                        &node,
                        &mut chat,
                        &mut chat_queue,
                        &chat_policy(flood_hops, well_known),
                        &chat_events,
                        now_ms,
                    )
                    .await;
                    if sent > 0 {
                        persist_counters().await;
                    }
                }
            }
        }
    };

    // Either loop ending (pump error, shutdown command) ends the session.
    tokio::select! {
        _ = pump_loop => {}
        _ = command_loop => {}
    }
}

/// Solicit one group member's identity over the group they were heard on.
///
/// The request is a multicast every member receives but only the filtered hint
/// answers. Routing follows the evidence that member's own frames left: their
/// trace route if one was observed, otherwise a flood budget no larger than
/// the distance they were last heard from. `reach` is the group's own
/// ceiling, which no observed distance raises.
async fn request_identity_over_group<M: MacBackend>(
    node: &LocalNode<M>,
    groups: &GroupRegistry,
    well_known: &WellKnownGroups,
    group: ShortGroupId,
    hint: NodeHint,
    route: Option<MemberRoute>,
    reach: u8,
) -> Result<(), MobileMeshError> {
    let (Some(key), Some(bound)) = (
        groups.key(&group),
        node_adapter::bound_group(node, groups, &group),
    ) else {
        return Err(MobileMeshError::UnknownConversation);
    };
    let options = group_identity_request_options(
        group_send_options(well_known, &key, reach, groups.region_code(&group)),
        route.as_ref(),
        reach,
    );
    bound
        .request_identity(&hint, &options)
        .await
        .map(|_| ())
        .map_err(|_| MobileMeshError::SendFailed)
}

/// Route an identity request on a group by what the member's frames showed,
/// starting from the group's own `base` options and never flooding past
/// `reach`. With nothing known about where the member is, the ask travels as
/// far as the group does.
fn group_identity_request_options(
    base: SendOptions,
    route: Option<&MemberRoute>,
    reach: u8,
) -> SendOptions {
    let options = match route {
        Some(route) if !route.route_hints.is_empty() => {
            let hops = route
                .route_hints
                .iter()
                .filter_map(|hint| <[u8; 2]>::try_from(hint.as_slice()).ok())
                .map(umsh_core::RepeaterHint)
                .collect::<Vec<_>>();
            // An over-long observed route is not a reason to fail the
            // request; fall back to flooding at the distance it implies.
            match base.clone().try_with_source_route(&hops) {
                Ok(options) => options,
                Err(_) => base.with_flood_hops(flood_budget(route.hop_count, reach)),
            }
        }
        Some(MemberRoute {
            hop_count: Some(hops),
            ..
        }) => base.with_flood_hops(flood_budget(Some(*hops), reach)),
        _ => base,
    };
    // Source-route construction and distance fallback can supply a budget.
    // Apply a zero reach last so neither re-enables flooding, and a region
    // has no flood left to confine.
    if reach == 0 {
        SendOptions {
            regions: umsh_core::RegionList::new(),
            ..options.no_flood()
        }
    } else {
        options
    }
}

/// The least time one page of a Peer Repeaters listing is waited for.
///
/// A repeater builds its answer from tables it already holds, so the wait is
/// the mesh crossing and the responder's own channel-access window, not any
/// work on its part.
const PEER_REPEATERS_PAGE_MIN_WAIT: Duration = Duration::from_secs(30);

/// Repeaters a page may cross back to an ask that reached `reach`
/// repeaters out.
///
/// The repeater floods its page, and its Route Retry, as far as the ask
/// came and a hop more, and never less than a send's usual budget; the
/// wait for the page has to cover that distance.
fn peer_repeaters_page_forwards(reach: u8) -> u8 {
    reach
        .saturating_add(1)
        .max(SendOptions::default().flood_hops.unwrap_or(0))
}

/// One Peer Repeaters page asked for and not yet answered.
struct PendingPeerRepeatersPage {
    /// Who was asked; an answer under this nonce from anyone else is noise.
    peer: PublicKey,
    deadline_ms: u64,
    response: oneshot::Sender<Result<MobileMeshPeerRepeatersPageRecord, MobileMeshError>>,
}

/// Settle the pages nobody is waiting for any longer: a deadline passed, or
/// the asker dropped its end. Run from the worker's tick.
fn service_peer_repeater_pages(
    pages: &Rc<RefCell<BTreeMap<u16, PendingPeerRepeatersPage>>>,
    now_ms: u64,
) {
    let mut pages = pages.borrow_mut();
    let settled: Vec<u16> = pages
        .iter()
        .filter(|(_, page)| page.response.is_closed() || now_ms >= page.deadline_ms)
        .map(|(nonce, _)| *nonce)
        .collect();
    for nonce in settled {
        if let Some(page) = pages.remove(&nonce) {
            // Sending to a closed channel is a no-op, so a dropped asker
            // costs nothing and an expired one hears why.
            let _ = page.response.send(Err(MobileMeshError::NoAnswer));
        }
    }
}

fn peer_repeaters_page_record(
    view: &umsh_node::mac_command::PeerRepeatersResponseView<'_>,
) -> MobileMeshPeerRepeatersPageRecord {
    MobileMeshPeerRepeatersPageRecord {
        entries: view.entries().map(peer_repeater_record).collect(),
        total: view.total(),
        next_cursor: view.cursor().map(Vec::from),
    }
}

fn peer_repeater_record(
    entry: umsh_node::mac_command::PeerRepeaterEntryView<'_>,
) -> MobileMeshPeerRepeaterRecord {
    let signal = entry.rssi_snr();
    let location = entry
        .location()
        .filter(|location| !location.is_unspecified());
    let (latitude_degrees, longitude_degrees, location_precision) = match location {
        None => (None, None, None),
        Some(location) => {
            let (latitude, longitude) = location.center();
            (
                Some(f64::from(latitude)),
                Some(f64::from(longitude)),
                Some(location.precision()),
            )
        }
    };
    MobileMeshPeerRepeaterRecord {
        hint: entry.hint().map(Vec::from).unwrap_or_default(),
        name: entry.name().map(String::from),
        rssi_dbm: signal.map(|(rssi, _)| rssi),
        snr_quarter_db: signal.map(|(_, snr)| snr.as_quarter_db_steps()),
        last_heard_minutes: entry.last_heard_min(),
        latitude_degrees,
        longitude_degrees,
        location_precision,
        region_codes: entry.regions().map(Vec::from).collect(),
    }
}

/// Seeds for a new chat engine session. The session identifier must not
/// repeat: the platform holds handles from earlier sessions, and a new engine
/// reissues them from the start.
fn chat_seeds() -> Seeds {
    use rand::Rng;

    let mut rng = rand::rng();
    Seeds {
        session_id: rng.next_u64().max(1),
        jitter_seed: rng.next_u64(),
    }
}

fn chat_policy(flood_hops: FloodHopSettings, well_known: WellKnownGroups) -> TransmitPolicy {
    TransmitPolicy {
        default_flood_hops: flood_hops.default_hops,
        well_known,
    }
}

/// What one frame to `conversation` carries for the text engine, as the
/// node measures it now. A peer is registered first, as sending to it
/// would; what cannot be measured keeps the engine's default.
async fn chat_budget<M: MacBackend>(
    node: &LocalNode<M>,
    groups: &GroupRegistry,
    policy: &TransmitPolicy,
    conversation: Option<ConversationKey>,
) -> usize {
    let Some(query) =
        conversation.and_then(|conversation| BudgetQuery::new(groups, policy, conversation))
    else {
        return MAX_FRAME;
    };
    if let Some(peer) = query.peer()
        && node.peer(peer).await.is_err()
    {
        return MAX_FRAME;
    }
    payload_budget(node, &query).await.unwrap_or(MAX_FRAME)
}

/// Send what the chat queue holds while its window has room, and publish
/// what the engine made of any frame that could not be sent. Returns how
/// many frames were sent.
/// A Meet frame as the node received it.
struct HeardMeet {
    from: PublicKey,
    broadcast: bool,
    rssi: Option<i16>,
    body: Vec<u8>,
}

/// Carries out what the contact exchange asks of the node, then publishes
/// what Add Peer shows if it changed.
async fn drive_meet<M: MacBackend>(
    meeting: &RefCell<PhoneMeeting>,
    node: &LocalNode<M>,
    now_ms: u64,
    states: &Slot<MobileMeetStateRecord>,
) {
    loop {
        let command = meeting.borrow_mut().meeting.command();
        match command {
            None => break,
            Some(MeetCommand::Open) => {
                let session = node.open_meet().await.ok();
                meeting
                    .borrow_mut()
                    .with(|meeting, changed| meeting.opened(now_ms, session, changed));
            }
            Some(MeetCommand::Send { to, frame, last }) => {
                let _ = node.send_meet(to.as_ref(), &frame, last).await;
            }
            Some(MeetCommand::Close) => node.close_meet().await,
        }
    }
    if let Some(state) = meeting.borrow_mut().take_state() {
        states.set(state);
    }
}

/// Now, in seconds since the Unix epoch, as a node identity's timestamp.
fn unix_seconds() -> u32 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            u32::try_from(since.as_secs()).unwrap_or(u32::MAX)
        })
}

async fn pump_chat<M: MacBackend>(
    node: &LocalNode<M>,
    chat: &mut MobileChatState,
    queue: &mut TransmitQueue,
    policy: &TransmitPolicy,
    events: &NotifyingSender<MobileChatWorkerEvent>,
    now_ms: u64,
) -> usize {
    let waited = queue.awaiting_secrecy();
    // A request for a session spends a frame counter, as a frame does.
    let asked = usize::from(
        chat.settle_secrecy_waits(queue, node, policy.default_flood_hops, now_ms)
            .await,
    );
    if !queue.has_pending() {
        // Frames that stopped waiting on a session failed.
        if waited != queue.awaiting_secrecy() {
            publish_chat_drain(chat.drain(), queue, events);
        }
        return asked;
    }
    let sent = chat.pump(queue, node, policy, now_ms).await;
    publish_chat_drain(chat.drain(), queue, events);
    sent + asked
}

/// Takes again where each peer's session with forward secrecy stands, once
/// `changed` says that may have changed, and reports it, with the
/// conversations whose next message goes under one.
async fn refresh_secrecy<M: MacBackend>(
    node: &LocalNode<M>,
    chat: &mut MobileChatState,
    book: &mut pfs::PfsBook,
    changed: &Cell<bool>,
    report: &Slot<SecrecyReport>,
) {
    if !changed.replace(false) {
        return;
    }
    let views = node.pfs_views().await;
    chat.hold_secrecy(
        views
            .iter()
            .filter(|(_, view)| matches!(view.phase, umsh_node::PfsPhase::Active { .. }))
            .map(|(peer, _)| peer.0)
            .collect(),
    );
    let sessions = book.sessions(&views, unix_ms());
    if let Some((conversations, sessions)) =
        book.changed(chat.forward_secret_conversations(), sessions)
    {
        report.set(SecrecyReport {
            conversations,
            sessions,
        });
    }
}

/// Milliseconds since the Unix epoch.
fn unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
        })
}

/// Publish a drain's records, and queue its frames for the radio.
fn publish_chat_drain(
    drain: ChatDrain,
    queue: &mut TransmitQueue,
    events: &NotifyingSender<MobileChatWorkerEvent>,
) {
    queue.enqueue(drain.outbound);
    for mutation in drain.mutations {
        let _ = events.send(MobileChatWorkerEvent::Mutation(mutation));
    }
    for delivery in drain.deliveries {
        let _ = events.send(MobileChatWorkerEvent::Delivery(delivery));
    }
    for repeats in drain.repeats {
        let _ = events.send(MobileChatWorkerEvent::Repeats(repeats));
    }
    for lookup in drain.lookups {
        let _ = events.send(MobileChatWorkerEvent::ArchiveLookup(lookup));
    }
    for resolution in drain.resolutions {
        let _ = events.send(MobileChatWorkerEvent::SenderResolution(resolution));
    }
    for request in drain.parts_requests {
        let _ = events.send(MobileChatWorkerEvent::PartsRequest(request));
    }
}

fn rx_record(rx: &RxSummary) -> MobileChatRxMetadataRecord {
    MobileChatRxMetadataRecord {
        rssi_dbm: rx.rssi_dbm,
        snr_centibels: rx.snr_centibels,
        lqi: rx.lqi,
        hop_count: rx.hop_count,
        route_hints: rx.route_hints.iter().map(|hint| hint.0.to_vec()).collect(),
        source_authenticated: rx.source_authenticated,
        buffered_age_seconds: rx.buffered_age_s,
    }
}

/// Attach a frame's radio metadata to the records it produced.
///
/// The engine is transport-agnostic, so this is the only place the two are
/// together. Only records describing received content carry it—an outbound
/// echo or a placeholder has no frame behind it.
fn attach_rx_metadata(mutations: &mut [MobileChatMutationRecord], rx: &MobileChatRxMetadataRecord) {
    for mutation in mutations {
        let describes_receipt = match mutation.kind {
            MobileChatMutationKind::Insert => {
                mutation.direction == Some(MobileChatDirection::Inbound)
                    && mutation.presence == MobileChatPresence::Present
            }
            MobileChatMutationKind::UpdateBody => true,
            MobileChatMutationKind::Edit
            | MobileChatMutationKind::Delete
            | MobileChatMutationKind::Placeholder => false,
        };
        if describes_receipt {
            mutation.rx = Some(rx.clone());
        }
    }
}

/// Remember how a group member was last reached, so a later request to them
/// can be routed by evidence instead of by a default flood budget.
fn remember_member_route(
    routes: &mut BTreeMap<(ShortGroupId, [u8; 3]), MemberRoute>,
    group: ShortGroupId,
    hint: NodeHint,
    rx: &MobileChatRxMetadataRecord,
) {
    routes.insert(
        (group, hint.0),
        MemberRoute {
            hop_count: rx.hop_count,
            route_hints: rx.route_hints.clone(),
        },
    );
}

/// The flood budget an observed hop count implies. A hop count includes the
/// final link into this device, which no repeater has to pay for, so the
/// budget is one less than the distance the frame was heard from—and at
/// least one, since a budget of zero forwards nowhere. With no distance
/// observed, it is `ceiling`, and no distance raises it past `ceiling`: a
/// member heard from farther away than the group reaches is asked only as
/// far as it does.
fn flood_budget(hop_count: Option<u8>, ceiling: u8) -> u8 {
    hop_count
        .map(|hops| hops.saturating_sub(1).max(1).min(ceiling))
        .unwrap_or(ceiling)
}

/// What the last frame from a group member showed about reaching them.
#[derive(Clone)]
struct MemberRoute {
    hop_count: Option<u8>,
    route_hints: Vec<Vec<u8>>,
}

fn decode_peer(address: &str) -> Result<PublicKey, MobileError> {
    let bytes = umsh_core::base58::decode(address.as_bytes())?;
    Ok(PublicKey(bytes))
}

fn decode_group_key(key: Vec<u8>) -> Result<GroupKey, MobileMeshError> {
    <[u8; 32]>::try_from(key.as_slice())
        .map(GroupKey)
        .map_err(|_| MobileMeshError::InvalidGroupKey)
}

fn decode_group_keys(keys: Vec<Vec<u8>>) -> Result<Vec<GroupKey>, MobileMeshError> {
    keys.into_iter().map(decode_group_key).collect()
}

/// The address of a group's chat.
fn group_chat_address(key: &GroupKey) -> String {
    crate::mobile_chat::group_address(crate::derive_short_group_id(key))
}

/// The digest a stored group row is found by: the key's SHA-256, in
/// lowercase hex.
fn group_key_digest(key: &GroupKey) -> String {
    use std::fmt::Write as _;
    use umsh_crypto::Sha256Provider as _;

    SoftwareSha256
        .hash(&[&key.0])
        .iter()
        .fold(String::with_capacity(64), |mut text, byte| {
            let _ = write!(text, "{byte:02x}");
            text
        })
}

/// The canonical fixed-width Base58 rendering of a peer key, matching what
/// `decode_peer` accepts and what the platform stores as an address.
pub(crate) fn encode_peer_address(peer: &PublicKey) -> String {
    umsh_core::base58::encode(&peer.0)
        .into_iter()
        .map(char::from)
        .collect()
}

fn emit_ping_failure(events: &NotifyingSender<MobileMeshPingEventRecord>, operation_id: u64) {
    emit_ping_outcome(events, operation_id, MobileMeshPingOutcome::Failed);
}

/// End a ping operation without an answer.
fn emit_ping_outcome(
    events: &NotifyingSender<MobileMeshPingEventRecord>,
    operation_id: u64,
    outcome: MobileMeshPingOutcome,
) {
    let _ = events.send(MobileMeshPingEventRecord {
        operation_id,
        outcome,
        round_trip_milliseconds: None,
        hop_count: None,
        route_hints: Vec::new(),
        trace_signal: Vec::new(),
        rssi_dbm: None,
        snr_centibels: None,
        lqi: None,
        via_route_retry: false,
        trace_truncated: false,
        forward: None,
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MobileChatDeliveryState;
    use crate::store::ChatBatchEffects;
    use std::time::Instant;
    use umsh_crypto::NodeIdentity;

    #[test]
    fn trace_signal_records_carry_readings_and_mark_bridged_hops() {
        let heard = MobileTraceSignalRecord::from(umsh_core::options::HopSignal::new(-97, 65));
        assert_eq!(heard.rssi_dbm, Some(-97));
        assert_eq!(heard.snr_centibels, Some(65));
        // A bridge measured nothing; both readings are absent rather than a
        // plausible-looking 0 dBm.
        let bridged = MobileTraceSignalRecord::from(umsh_core::options::HopSignal::POINT_TO_POINT);
        assert_eq!(bridged.rssi_dbm, None);
        assert_eq!(bridged.snr_centibels, None);
    }

    /// The measurements of an answer that carried nothing, for a test to
    /// fill in: whatever fields the node's features give it are left as
    /// they are.
    fn unanswered_pong() -> PongMetadata {
        PongMetadata::from_path(0, &Default::default(), None, None, false)
    }

    /// A trace that lost hops in transit keeps the hops it has and says
    /// it lost the rest, with the hop count, so it is never drawn as the
    /// whole path.
    #[test]
    fn a_truncated_ping_trace_keeps_its_nearest_hints_and_says_so() {
        let metadata = |trace_truncated, hop_count| PongMetadata {
            round_trip_ms: 900,
            hop_count,
            route_hints: vec![umsh_core::RepeaterHint([0xA1, 0x01])],
            trace_signal: vec![umsh_core::options::HopSignal::new(-97, 65)],
            trace_truncated,
            rssi_dbm: Some(-90),
            snr_centibels: Some(40),
            lqi: None,
            ..unanswered_pong()
        };
        let whole = ping_reply_record(7, &metadata(false, Some(2)));
        assert_eq!(whole.route_hints, [vec![0xA1, 0x01]]);
        assert_eq!(whole.trace_signal.len(), 1);
        assert!(!whole.trace_truncated);
        for hop_count in [Some(5), None] {
            let partial = ping_reply_record(7, &metadata(true, hop_count));
            assert_eq!(partial.route_hints, [vec![0xA1, 0x01]]);
            assert_eq!(partial.trace_signal.len(), 1);
            assert!(partial.trace_truncated);
            assert_eq!(partial.hop_count, hop_count);
            assert_eq!(partial.rssi_dbm, Some(-90));
        }
    }

    /// The way out a Route Report carried rides the record whole: the
    /// hints in the order the ping crossed them, and how the peer heard it.
    #[test]
    fn a_reported_way_out_rides_the_ping_record() {
        let pong = PongMetadata {
            round_trip_ms: 900,
            hop_count: Some(1),
            forward: Some(umsh_node::ForwardLeg {
                hop_count: Some(3),
                route_hints: vec![
                    umsh_core::RepeaterHint([0xA1, 0x01]),
                    umsh_core::RepeaterHint([0xB2, 0x02]),
                ],
                trace_signal: vec![
                    umsh_core::options::HopSignal::new(-104, 35),
                    umsh_core::options::HopSignal::POINT_TO_POINT,
                ],
                trace_truncated: true,
                rssi_dbm: Some(-99),
                snr_centibels: Some(70),
                accepted: true,
            }),
            ..unanswered_pong()
        };
        let forward = ping_reply_record(7, &pong).forward.unwrap();
        assert_eq!(forward.hop_count, Some(3));
        assert_eq!(forward.route_hints, [vec![0xA1, 0x01], vec![0xB2, 0x02]]);
        assert_eq!(
            forward.trace_signal,
            [
                MobileTraceSignalRecord {
                    rssi_dbm: Some(-104),
                    snr_centibels: Some(35),
                },
                MobileTraceSignalRecord {
                    rssi_dbm: None,
                    snr_centibels: None,
                },
            ]
        );
        assert!(forward.truncated);
        assert_eq!(
            (forward.rssi_dbm, forward.snr_centibels),
            (Some(-99), Some(70))
        );
        assert_eq!(ping_reply_record(7, &unanswered_pong()).forward, None);
    }

    /// A reply that answered only the Route Retry says so: the first
    /// attempt failed on one leg or the other.
    #[test]
    fn a_ping_answered_by_its_route_retry_says_so() {
        let metadata = |via_route_retry| PongMetadata {
            round_trip_ms: 900,
            hop_count: Some(1),
            route_hints: Vec::new(),
            trace_signal: Vec::new(),
            trace_truncated: false,
            rssi_dbm: None,
            snr_centibels: None,
            lqi: None,
            via_route_retry,
            ..unanswered_pong()
        };
        assert!(ping_reply_record(7, &metadata(true)).via_route_retry);
        assert!(!ping_reply_record(7, &metadata(false)).via_route_retry);
    }

    fn identity(seed: u8) -> Arc<MobileIdentity> {
        let identity = SoftwareIdentity::from_secret_bytes(&[seed; 32]);
        let public_identity = crate::public_identity_record(identity.public_key());
        Arc::new(MobileIdentity {
            identity: Mutex::new(Some(identity)),
            public_identity,
        })
    }

    fn address(identity: &MobileIdentity) -> String {
        identity.public_identity.canonical_address.clone()
    }

    /// A peer registration for `address`, not known to be mobile.
    fn stationary(address: String) -> MobilePeerRegistrationRecord {
        MobilePeerRegistrationRecord {
            address,
            mobile: false,
        }
    }

    /// The chat effects the worker has reported since the last call, as a
    /// store would take them. For a session with no store attached.
    fn chat_effects(session: &MobileMeshSession) -> ChatBatchEffects {
        chat_store::effects(
            session
                .chat_events
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .try_iter()
                .collect(),
        )
    }

    /// Composing without a store, for the tests of the session and its
    /// engine: what the chat store does, without the storing.
    impl MobileMeshSession {
        async fn compose_typed(
            &self,
            conversation_address: String,
            client_token: u32,
            text: String,
            forward_secret: Option<bool>,
        ) -> Result<MobileChatComposeBatchRecord, MobileMeshError> {
            let request = ChatComposeRequest::Typed {
                text,
                forward_secret,
            };
            self.compose_chat(conversation_address, client_token, request)
                .await
        }

        async fn compose_text(
            &self,
            conversation_address: String,
            client_token: u32,
            body: String,
        ) -> Result<MobileChatComposeBatchRecord, MobileMeshError> {
            let request = ChatComposeRequest::Text { body };
            self.compose_chat(conversation_address, client_token, request)
                .await
        }
    }

    // ─── Reading a device whole, across the mesh ─────────────────────────

    fn is_reply(property: u32, value: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; 512];
        let len = frame::prop_is(&mut buf, 0, property, value).unwrap();
        buf.truncate(len);
        buf
    }

    /// A `CMD_PROP_ARE` answering the first `answered` of `keys` with an
    /// empty value each, as a device that ran out of room would.
    fn are_reply(keys: &[u32]) -> Vec<u8> {
        let mut buf = vec![0u8; 512];
        let mut writer = frame::prop_are(&mut buf, 0).unwrap();
        for key in keys {
            writer.write_entry(*key, &[]).unwrap();
        }
        let len = writer.finish();
        buf.truncate(len);
        buf
    }

    /// Ask what the outstanding request was, without decoding the frame.
    fn asked(crawl: &FetchCrawl) -> Vec<u32> {
        crawl.asked.clone()
    }

    #[test]
    fn battery_diagnostics_mesh_fetch_keeps_the_group_in_one_request() {
        let keys = [
            vec![prop::BATTERY],
            umsh_ulcp::battery_diagnostics::KEYS.to_vec(),
        ]
        .concat();
        let mut crawl = FetchCrawl::new(keys.clone(), true);
        let request = crawl.next_request().unwrap().unwrap();
        assert_eq!(
            frame::Frame::parse(&request).unwrap().command(),
            Some(frame::Cmd::PropMultiGet)
        );
        assert_eq!(asked(&crawl), keys);
        assert!(crawl.pending.is_empty());
        crawl.receive(&are_reply(&keys)).unwrap();
        assert_eq!(crawl.answers.len(), 14);
        assert!(crawl.next_request().unwrap().is_none());

        let mut legacy = FetchCrawl::new(keys, false);
        let request = legacy.next_request().unwrap().unwrap();
        assert_eq!(
            frame::Frame::parse(&request).unwrap().command(),
            Some(frame::Cmd::PropGet)
        );
        assert_eq!(asked(&legacy), vec![prop::BATTERY]);
    }

    #[test]
    fn temperature_mesh_fetch_batches_initial_read_and_only_continues_missing_names() {
        let keys = vec![prop::TEMPERATURES, prop::TEMPERATURE_NAMES];
        let mut crawl = FetchCrawl::new(keys.clone(), true);
        let request = crawl.next_request().unwrap().unwrap();
        let request = frame::Frame::parse(&request).unwrap();
        assert_eq!(request.command(), Some(frame::Cmd::PropMultiGet));
        assert_eq!(
            frame::MultiGetKeys::new(request.payload)
                .collect::<Result<Vec<_>, _>>()
                .unwrap(),
            keys
        );
        crawl.receive(&are_reply(&keys[..1])).unwrap();
        let next = crawl.next_request().unwrap().unwrap();
        let next = frame::Frame::parse(&next).unwrap();
        assert_eq!(next.command(), Some(frame::Cmd::PropGet));
        assert_eq!(asked(&crawl), [prop::TEMPERATURE_NAMES]);
        crawl
            .receive(&is_reply(prop::TEMPERATURE_NAMES, b"\x03MCU"))
            .unwrap();
        assert_eq!(crawl.answers.len(), 2);
        assert!(crawl.next_request().unwrap().is_none());
    }

    /// A whole category, for the crawl's batch handling.
    fn long_list() -> Vec<u32> {
        vec![
            prop::PHY_ENABLED,
            prop::PHY_FREQ,
            prop::PHY_TX_POWER,
            prop::PHY_LORA_BW,
            prop::PHY_LORA_SF,
            prop::PHY_LORA_CR,
            prop::PHY_DUTY_NOW,
            prop::PHY_DUTY_LIMIT,
            prop::DEV_NAME,
            prop::DEV_DISCOVERABLE,
        ]
    }

    #[test]
    fn a_fetch_asks_for_what_it_was_given_and_nothing_else() {
        let mut crawl = FetchCrawl::new(long_list(), true);
        crawl.next_request().unwrap().unwrap();
        assert_eq!(asked(&crawl), long_list());

        // An administrator reads everything: the host domain and session
        // state answer over the mesh like any other property, so a fetch
        // queues what it was given and lets each key fail on its own
        // terms.
        let unfiltered = FetchCrawl::new(
            vec![prop::DEV_NAME, prop::HOST_KEY, prop::MAC_PROMISCUOUS],
            true,
        );
        assert_eq!(
            unfiltered.pending,
            vec![prop::DEV_NAME, prop::HOST_KEY, prop::MAC_PROMISCUOUS]
        );
    }

    #[test]
    fn a_fetch_asks_again_for_what_a_short_answer_left_out() {
        let mut crawl = FetchCrawl::new(long_list(), true);
        crawl.next_request().unwrap().unwrap();
        let batch = asked(&crawl);
        assert!(batch.len() > 1);

        // The device stopped before its answer overflowed.
        crawl.receive(&are_reply(&batch[..2])).unwrap();
        assert_eq!(
            crawl
                .pending
                .iter()
                .take(batch.len() - 2)
                .copied()
                .collect::<Vec<_>>(),
            batch[2..].to_vec(),
            "the unanswered keys go back to the front of the queue"
        );
        assert_eq!(crawl.answers.len(), 2);
    }

    /// A device that leaves a position out shifts every answer after it.
    /// None of those is filed under the key it landed on; they are asked
    /// for again instead.
    #[test]
    fn a_fetch_never_files_a_value_under_the_wrong_key() {
        let mut crawl = FetchCrawl::new(long_list(), true);
        crawl.next_request().unwrap().unwrap();
        let batch = asked(&crawl);
        assert!(batch.len() > 2);

        // The second position is missing, so the third key's value sits
        // where the second was asked for.
        crawl.receive(&are_reply(&[batch[0], batch[2]])).unwrap();
        assert_eq!(crawl.answers.len(), 1);
        assert_eq!(crawl.answers[0].property_id, batch[0]);
        assert_eq!(
            crawl
                .pending
                .iter()
                .take(batch.len() - 1)
                .copied()
                .collect::<Vec<_>>(),
            batch[1..].to_vec(),
            "everything from the misplaced answer on is asked for again"
        );
    }

    #[test]
    fn a_fetch_falls_back_to_one_property_at_a_time() {
        let mut crawl = FetchCrawl::new(long_list(), true);
        crawl.next_request().unwrap().unwrap();
        let batch = asked(&crawl);

        // A device that declines the command itself, whatever the hint
        // said.
        crawl
            .receive(&is_reply(
                prop::LAST_STATUS,
                &[umsh_ulcp::Status::UNIMPLEMENTED.0 as u8],
            ))
            .unwrap();
        assert!(!crawl.multi);
        assert_eq!(
            crawl
                .pending
                .iter()
                .take(batch.len())
                .copied()
                .collect::<Vec<_>>(),
            batch
        );

        crawl.next_request().unwrap().unwrap();
        assert_eq!(asked(&crawl), vec![batch[0]]);

        // A property it will not report comes back as a refusal rather
        // than as nothing: the caller has a screen to draw either way,
        // and "would not say" is not "never asked".
        crawl
            .receive(&is_reply(
                prop::LAST_STATUS,
                &[umsh_ulcp::Status::PROP_NOT_FOUND.0 as u8],
            ))
            .unwrap();
        assert_eq!(crawl.answers.len(), 1);
        assert_eq!(crawl.answers[0].property_id, batch[0]);
        assert!(crawl.answers[0].value.is_none());
        assert_eq!(
            crawl.answers[0].status_code,
            Some(umsh_ulcp::Status::PROP_NOT_FOUND.0)
        );
        assert!(!crawl.pending.contains(&batch[0]));
    }

    /// Every statistic a forwarding device reports is one request.
    #[test]
    fn the_statistics_screen_is_one_request() {
        use umsh_ulcp::ids::cap;
        let caps = [cap::STATS, cap::REPEATER, cap::MESHCORE_FORWARDER]
            .iter()
            .flat_map(|value| {
                let mut bytes = [0; umsh_ulcp::pui::MAX_LEN];
                let len = umsh_ulcp::pui::encode(*value, &mut bytes).unwrap();
                bytes[..len].to_vec()
            })
            .collect();
        let stats = crate::ulcp::ulcp_category_properties(
            crate::ulcp::UlcpManageCategory::Statistics,
            caps,
        )
        .unwrap();
        let mut crawl = FetchCrawl::new(stats.clone(), true);
        crawl.next_request().unwrap().unwrap();
        assert_eq!(asked(&crawl), stats);
        assert!(crawl.pending.is_empty());
    }

    /// A list longer than one request frame holds is asked for in as many
    /// frames as it takes, each as full as it can be.
    #[test]
    fn a_fetch_fills_each_request_frame() {
        // Two-octet keys, far more than one frame holds.
        let keys: Vec<u32> = (200..400).collect();
        let mut crawl = FetchCrawl::new(keys.clone(), true);
        let mut asked_in_order = Vec::new();
        while let Some(request) = crawl.next_request().unwrap() {
            assert!(request.len() <= umsh_node_mgmt::REQUEST_MAX);
            let batch = asked(&crawl);
            // Another key would not have fit.
            if !crawl.pending.is_empty() {
                assert!(request.len() + 2 > umsh_node_mgmt::REQUEST_MAX);
            }
            crawl.receive(&are_reply(&batch)).unwrap();
            asked_in_order.extend(batch);
        }
        assert_eq!(asked_in_order, keys);
    }

    /// The identity card: capabilities, firmware version, name, model and
    /// the host it serves in a single exchange, which is what every later
    /// screen is planned against and what caching it saves on every
    /// reopen.
    #[test]
    fn the_identity_card_is_one_exchange() {
        let card = crate::ulcp::ulcp_card_properties();
        let mut crawl = FetchCrawl::new(card.clone(), true);
        crawl.next_request().unwrap().unwrap();
        assert_eq!(asked(&crawl), card);

        crawl.receive(&are_reply(&card)).unwrap();
        assert!(crawl.pending.is_empty(), "one exchange covered the card");
        assert_eq!(crawl.answers.len(), card.len());
        assert!(crawl.next_request().unwrap().is_none());
    }

    #[tokio::test]
    async fn the_phones_node_key_is_what_a_device_lists() {
        let directory = tempfile::tempdir().unwrap();
        let phone_identity = identity(21);
        let store = MobileCounterStore::new(directory.path().display().to_string()).unwrap();
        let phone = MobileMeshSession::start(phone_identity.clone(), store)
            .await
            .unwrap();
        assert_eq!(
            phone.node_public_key(),
            decode_peer(&address(&phone_identity)).unwrap().0.to_vec()
        );
    }

    /// Poll until a request addressed to each of `devices` has left,
    /// completing every frame as it goes, and hand back the management
    /// events seen on the way.
    fn await_requests_to(
        phone: &MobileMeshSession,
        devices: &[&MobileIdentity],
    ) -> Vec<MobileMeshManagementEventRecord> {
        let mut unseen: Vec<NodeHint> = devices
            .iter()
            .map(|device| decode_peer(&address(device)).unwrap().hint())
            .collect();
        let mut events = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !unseen.is_empty() {
            assert!(Instant::now() < deadline, "no request went to {unseen:?}");
            let update = phone.poll_update();
            events.extend(update.management_events);
            for frame in update.outbound_frames {
                phone.complete_outbound_frame(frame.id, true).unwrap();
                let header = umsh_core::PacketHeader::parse(&frame.data).unwrap();
                unseen.retain(|hint| header.dst != Some(*hint));
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        events
    }

    /// Poll until `operation_id` ends, completing frames as they leave.
    fn await_end(phone: &MobileMeshSession, operation_id: u64) -> MobileMeshManagementEventRecord {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            assert!(
                Instant::now() < deadline,
                "operation {operation_id} never ended"
            );
            let update = phone.poll_update();
            for frame in update.outbound_frames {
                phone.complete_outbound_frame(frame.id, true).unwrap();
            }
            if let Some(event) = update.management_events.into_iter().find(|event| {
                event.operation_id == operation_id
                    && event.outcome != MobileMeshManagementOutcome::Progress
            }) {
                return event;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[tokio::test]
    async fn two_devices_are_managed_at_once() {
        let directory = tempfile::tempdir().unwrap();
        let first_device = identity(23);
        let second_device = identity(26);
        let store = MobileCounterStore::new(directory.path().display().to_string()).unwrap();
        let phone = MobileMeshSession::start(identity(22), store).await.unwrap();

        let first = phone
            .begin_management_get(address(&first_device), prop::DEV_NAME)
            .unwrap();
        let second = phone
            .begin_management_fetch(address(&second_device), vec![prop::CAPS], true)
            .unwrap();
        assert_ne!(first, second);

        // Neither device answers here, so both are still waiting when
        // their requests have gone out—and neither was refused for the
        // other's sake.
        let events = await_requests_to(&phone, &[&first_device, &second_device]);
        assert!(
            events
                .iter()
                .all(|event| event.outcome == MobileMeshManagementOutcome::Progress),
            "{events:?}"
        );
    }

    #[tokio::test]
    async fn a_device_runs_its_operations_one_at_a_time() {
        let directory = tempfile::tempdir().unwrap();
        let device = identity(23);
        let store = MobileCounterStore::new(directory.path().display().to_string()).unwrap();
        let phone = MobileMeshSession::start(identity(22), store).await.unwrap();

        let first = phone
            .begin_management_get(address(&device), prop::DEV_NAME)
            .unwrap();
        let second = phone
            .begin_management_get(address(&device), prop::DEV_MODEL)
            .unwrap();
        let events = await_requests_to(&phone, &[&device]);
        assert!(events.iter().all(|event| event.operation_id != second));

        // The first stopping is what lets the second go.
        phone.cancel_management(first).unwrap();
        let canceled = await_end(&phone, first);
        assert_eq!(canceled.outcome, MobileMeshManagementOutcome::Canceled);
        assert_eq!(canceled.peer_address, address(&device));
        await_requests_to(&phone, &[&device]);

        // An operation waiting its turn cancels without ever going out.
        let third = phone
            .begin_management_get(address(&device), prop::DEV_NAME)
            .unwrap();
        phone.cancel_management(third).unwrap();
        assert_eq!(
            await_end(&phone, third).outcome,
            MobileMeshManagementOutcome::Canceled
        );
        phone.cancel_management(second).unwrap();
        assert_eq!(
            await_end(&phone, second).outcome,
            MobileMeshManagementOutcome::Canceled
        );
    }

    #[tokio::test]
    async fn a_request_larger_than_one_payload_is_refused_before_it_is_sent() {
        let directory = tempfile::tempdir().unwrap();
        let phone_identity = identity(24);
        let device = address(&identity(25));
        let store = MobileCounterStore::new(directory.path().display().to_string()).unwrap();
        let phone = MobileMeshSession::start(phone_identity, store)
            .await
            .unwrap();

        assert_eq!(
            phone.begin_management_set(device.clone(), prop::DEV_NAME, vec![0x41; 400]),
            Err(MobileMeshError::InvalidRequest)
        );
        assert_eq!(
            phone.begin_management_get_many(device, Vec::new()),
            Err(MobileMeshError::InvalidRequest)
        );
    }

    /// The 3-byte hint a node's multicast frames claim, which is the leading
    /// bytes of its public key.
    fn hint_of(identity: &MobileIdentity) -> Vec<u8> {
        decode_peer(&address(identity)).unwrap().0[..3].to_vec()
    }

    async fn group_session(name: &str) -> Arc<MobileMeshSession> {
        let directory = tempfile::tempdir().unwrap();
        let store =
            MobileCounterStore::new(directory.path().join(name).display().to_string()).unwrap();
        // The temp directory must outlive the session's counter store.
        std::mem::forget(directory);
        MobileMeshSession::start(identity(31), store).await.unwrap()
    }

    /// Keys as the platform registers them, each at the default reach.
    fn group_registrations(keys: Vec<Vec<u8>>) -> Vec<MobileGroupRegistrationRecord> {
        keys.into_iter()
            .map(|key| MobileGroupRegistrationRecord {
                key,
                max_flood_hops: None,
                region_code: None,
            })
            .collect()
    }

    #[tokio::test]
    async fn group_registration_is_idempotent_and_reversible() {
        let session = group_session("groups").await;
        let key = vec![0x5au8; 32];

        session
            .register_groups(group_registrations(vec![key.clone()]))
            .await
            .unwrap();
        // Re-registering an already-joined group restates the current
        // state, which is what a session-start replay does.
        session
            .register_groups(group_registrations(vec![key.clone()]))
            .await
            .unwrap();
        session.remove_groups(vec![key.clone()]).await.unwrap();
        // Leaving a group that is not joined is likewise not an error.
        session.remove_groups(vec![key.clone()]).await.unwrap();
        // And the key can come back afterwards.
        session
            .register_groups(group_registrations(vec![key]))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn flood_hop_settings_are_bounded_by_the_wire_field() {
        let session = group_session("floodhops").await;
        session.set_flood_hops(0, 0).await.unwrap();
        session
            .set_flood_hops(umsh_mac::MAX_FLOOD_HOPS, umsh_mac::MAX_FLOOD_HOPS)
            .await
            .unwrap();
        assert_eq!(
            session
                .set_flood_hops(umsh_mac::MAX_FLOOD_HOPS + 1, 0)
                .await,
            Err(MobileMeshError::InvalidRequest)
        );
        assert_eq!(
            session
                .set_flood_hops(0, umsh_mac::MAX_FLOOD_HOPS + 1)
                .await,
            Err(MobileMeshError::InvalidRequest)
        );
        assert_eq!(
            session
                .register_groups(vec![MobileGroupRegistrationRecord {
                    key: vec![0x5a; 32],
                    max_flood_hops: Some(umsh_mac::MAX_FLOOD_HOPS + 1),
                    region_code: None,
                }])
                .await,
            Err(MobileMeshError::InvalidRequest)
        );
    }

    /// A group's reach is what the user set for it, else the session
    /// default—and the well-known groups never exceed what the protocol
    /// fixes for them, whatever was asked.
    #[test]
    fn group_reach_honors_registered_ceiling_and_protocol_ceiling() {
        let settings = FloodHopSettings {
            default_hops: 10,
            beacon_hops: 5,
        };
        let private_key = GroupKey([0x11; 32]);
        let private_id = crate::derive_short_group_id(&private_key);
        let public_key = *umsh_node::Group::public(WellKnownGroups::PUBLIC_NAME)
            .unwrap()
            .key();
        let public_id = crate::derive_short_group_id(&public_key);
        let emergency_key = *umsh_node::Group::public(WellKnownGroups::EMERGENCY_NAME)
            .unwrap()
            .key();
        let emergency_id = crate::derive_short_group_id(&emergency_key);

        let well_known = WellKnownGroups::derive();
        let reach = |registry: &GroupRegistry, group: &ShortGroupId| {
            node_adapter::group_reach(registry, &well_known, group, settings.default_hops)
        };

        let mut registry = GroupRegistry::default();
        registry.register(private_id, private_key, None, None);
        registry.register(public_id, public_key, Some(12), None);
        registry.register(emergency_id, emergency_key, None, None);

        assert_eq!(reach(&registry, &private_id), 10);
        assert_eq!(
            reach(&registry, &public_id),
            node_adapter::WELL_KNOWN_GROUP_MAX_FLOOD_HOPS
        );
        assert_eq!(
            reach(&registry, &emergency_id),
            node_adapter::WELL_KNOWN_GROUP_MAX_FLOOD_HOPS
        );

        registry.register(private_id, private_key, Some(3), None);
        assert_eq!(reach(&registry, &private_id), 3);
        // Below the protocol ceiling, the user's own choice stands.
        registry.register(public_id, public_key, Some(2), None);
        assert_eq!(reach(&registry, &public_id), 2);
    }

    #[test]
    fn flood_budget_follows_observed_distance_then_the_default() {
        assert_eq!(flood_budget(None, 10), 10);
        assert_eq!(flood_budget(None, 0), 0);
        // One hop is a direct neighbor: nothing to forward through, but a
        // budget of zero would forward nowhere at all.
        assert_eq!(flood_budget(Some(1), 10), 1);
        assert_eq!(flood_budget(Some(4), 10), 3);
        // Farther than the group reaches: asked only as far as it does.
        assert_eq!(flood_budget(Some(15), 10), 10);
        assert_eq!(flood_budget(Some(11), 10), 10);
    }

    fn default_group_keys() -> (WellKnownGroups, GroupKey, GroupKey, GroupKey) {
        let well_known = WellKnownGroups::derive();
        let public = well_known.public;
        let emergency = well_known.emergency;
        (well_known, public, emergency, GroupKey([0x11; 32]))
    }

    /// A group's region confines its floods, except on `EMERGENCY`, which
    /// is never confined.
    #[test]
    fn emergency_is_never_confined_to_a_region() {
        let (well_known, public, emergency, private) = default_group_keys();
        for (key, confined) in [(public, true), (private, true), (emergency, false)] {
            let options = group_send_options(&well_known, &key, 5, Some([0x12, 0x34]));
            assert_eq!(!options.regions.is_empty(), confined);
        }
    }

    /// A member heard from farther than a default group reaches is asked no
    /// farther than it does, whether the request floods on the observed
    /// distance or falls back to it from a route too long to carry.
    #[test]
    fn group_identity_request_never_floods_past_the_group_reach() {
        let (well_known, public, emergency, private) = default_group_keys();
        let reach = node_adapter::WELL_KNOWN_GROUP_MAX_FLOOD_HOPS;
        for key in [public, emergency, private] {
            for route in [
                MemberRoute {
                    hop_count: Some(15),
                    route_hints: Vec::new(),
                },
                // Over-long: the source-route fallback.
                MemberRoute {
                    hop_count: Some(15),
                    route_hints: vec![vec![1, 2]; 16],
                },
            ] {
                let options = group_identity_request_options(
                    group_send_options(&well_known, &key, reach, None),
                    Some(&route),
                    reach,
                );
                assert_eq!(options.flood_hops, Some(reach));
                assert_eq!(options.source_route, None);
            }
        }
    }

    /// `EMERGENCY` carries the request in the clear, as every send there;
    /// other groups keep it encrypted. Every group names us in full, and
    /// routing never changes either.
    #[test]
    fn group_identity_request_is_unencrypted_only_on_emergency() {
        let (well_known, public, emergency, private) = default_group_keys();
        for (key, encrypted) in [(public, true), (emergency, false), (private, true)] {
            for route in [
                None,
                Some(MemberRoute {
                    hop_count: Some(4),
                    route_hints: Vec::new(),
                }),
                Some(MemberRoute {
                    hop_count: Some(2),
                    route_hints: vec![vec![1, 2]],
                }),
                Some(MemberRoute {
                    hop_count: Some(17),
                    route_hints: vec![vec![1, 2]; 16],
                }),
            ] {
                let options = group_identity_request_options(
                    group_send_options(&well_known, &key, 10, None),
                    route.as_ref(),
                    10,
                );
                assert_eq!(options.encrypted, encrypted);
                assert!(options.full_source);
            }
        }
    }

    #[test]
    fn group_identity_discovery_respects_zero_flood_setting_with_learned_routes() {
        for route in [
            None,
            Some(MemberRoute {
                hop_count: Some(4),
                route_hints: Vec::new(),
            }),
            Some(MemberRoute {
                hop_count: Some(2),
                route_hints: vec![vec![1, 2]],
            }),
            // An overlong source route falls back to a flood-distance estimate.
            Some(MemberRoute {
                hop_count: Some(17),
                route_hints: vec![vec![1, 2]; 16],
            }),
        ] {
            let (well_known, public, _, _) = default_group_keys();
            let options = group_identity_request_options(
                group_send_options(&well_known, &public, 0, None),
                route.as_ref(),
                0,
            );
            assert_eq!(options.flood_hops, None);
            if route
                .as_ref()
                .is_some_and(|route| route.route_hints.len() == 1)
            {
                assert_eq!(
                    options.source_route.as_deref(),
                    Some(&[umsh_core::RepeaterHint([1, 2])][..])
                );
            }
        }
    }

    #[tokio::test]
    async fn group_keys_must_be_full_length() {
        let session = group_session("shortkey").await;
        assert_eq!(
            session
                .register_groups(group_registrations(vec![vec![0x01; 31]]))
                .await,
            Err(MobileMeshError::InvalidGroupKey)
        );
        assert_eq!(
            session.remove_groups(vec![Vec::new()]).await,
            Err(MobileMeshError::InvalidGroupKey)
        );
    }

    #[tokio::test]
    async fn the_phone_mac_holds_more_groups_than_the_embedded_default() {
        let session = group_session("capacity").await;
        // Distinct keys, one per slot the phone advertises.
        let keys: Vec<Vec<u8>> = (0..MOBILE_MAC_GROUPS)
            .map(|index| {
                let mut key = vec![0u8; 32];
                key[0] = index as u8;
                key[1] = 0xA5;
                key
            })
            .collect();
        assert!(keys.len() > umsh_mac::DEFAULT_GROUPS);
        session
            .register_groups(group_registrations(keys))
            .await
            .unwrap();

        let overflow = vec![vec![0xFFu8; 32]];
        assert_eq!(
            session.register_groups(group_registrations(overflow)).await,
            Err(MobileMeshError::GroupCapacity)
        );
    }

    #[tokio::test]
    async fn two_rust_sessions_complete_an_authenticated_ping() {
        let directory = tempfile::tempdir().unwrap();
        let alice_identity = identity(7);
        let bob_identity = identity(9);
        let alice_root = directory.path().join("alice");
        let bob_root = directory.path().join("bob");
        let alice_store = MobileCounterStore::new(alice_root.display().to_string()).unwrap();
        let bob_store = MobileCounterStore::new(bob_root.display().to_string()).unwrap();
        let alice = MobileMeshSession::start(alice_identity.clone(), alice_store)
            .await
            .unwrap();
        let bob = MobileMeshSession::start(bob_identity.clone(), bob_store)
            .await
            .unwrap();
        // Constructing or repeatedly rebooting a session is read-only. The
        // first reservation write must be caused by an actual authenticated
        // send, never by startup.
        assert!(!alice_root.exists());
        assert!(!bob_root.exists());

        // Each endpoint knows the other peer, as it would from its durable peer
        // registry in the application. Starting both pings registers both keys
        // through the same public Rust API without test-only MAC access.
        let operation = alice.ping(address(&bob_identity), None).unwrap();
        let _ = bob.ping(address(&alice_identity), None).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let alice_update = alice.poll_update();
            for frame in alice_update.outbound_frames {
                assert!(
                    alice_root.exists(),
                    "Alice released a frame before persisting its reservation"
                );
                alice.complete_outbound_frame(frame.id, true).unwrap();
                bob.receive(MobileMeshRxRecord {
                    data: frame.data,
                    rssi_dbm: Some(-40),
                    lqi: None,
                    snr_cb: Some(100),
                    was_buffered: false,
                    was_acknowledged: false,
                    age_seconds: 0,
                    rx_end_ms: Some(0),
                })
                .unwrap();
            }
            if let Some(event) = alice_update.ping_events.into_iter().next() {
                assert_eq!(event.operation_id, operation);
                assert_eq!(event.outcome, MobileMeshPingOutcome::Reply);
                assert!(event.round_trip_milliseconds.is_some());
                assert_eq!(event.hop_count, Some(1));
                assert!(event.route_hints.is_empty());
                assert_eq!(event.rssi_dbm, Some(-42));
                assert_eq!(event.snr_centibels, Some(90));
                assert_eq!(event.lqi, None);
                // Bob answered with a Route Report: how it heard the ping.
                assert_eq!(
                    event.forward,
                    Some(MobileMeshPingLegRecord {
                        hop_count: Some(1),
                        route_hints: Vec::new(),
                        trace_signal: Vec::new(),
                        truncated: false,
                        rssi_dbm: Some(-40),
                        snr_centibels: Some(100),
                    })
                );
                break;
            }

            let bob_update = bob.poll_update();
            for frame in bob_update.outbound_frames {
                assert!(
                    bob_root.exists(),
                    "Bob released a frame before persisting its reservation"
                );
                bob.complete_outbound_frame(frame.id, true).unwrap();
                alice
                    .receive(MobileMeshRxRecord {
                        data: frame.data,
                        rssi_dbm: Some(-42),
                        lqi: None,
                        snr_cb: Some(90),
                        was_buffered: false,
                        was_acknowledged: false,
                        age_seconds: 0,
                        rx_end_ms: Some(0),
                    })
                    .unwrap();
            }
            assert!(Instant::now() < deadline, "ping did not complete");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Drive one authenticated ping between the two sessions to completion,
    /// shuttling frames both ways.
    async fn complete_ping(alice: &MobileMeshSession, bob: &MobileMeshSession, target: String) {
        ping_along(alice, bob, target, None).await;
    }

    /// Drive one authenticated ping, along `path` when one is given, to its
    /// answer.
    async fn ping_along(
        alice: &MobileMeshSession,
        bob: &MobileMeshSession,
        target: String,
        path: Option<MobileMeshExplicitPath>,
    ) -> MobileMeshPingEventRecord {
        ping_noting_sources(alice, bob, target, path).await.0
    }

    /// Drive one authenticated ping as [`ping_along`] does, and say for
    /// each frame Alice sent whether it named her by her full key.
    async fn ping_noting_sources(
        alice: &MobileMeshSession,
        bob: &MobileMeshSession,
        target: String,
        path: Option<MobileMeshExplicitPath>,
    ) -> (MobileMeshPingEventRecord, Vec<bool>) {
        let operation = alice.ping(target, path).unwrap();
        let mut sources = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let alice_update = alice.poll_update();
            for frame in alice_update.outbound_frames {
                let header = umsh_core::PacketHeader::parse(&frame.data).unwrap();
                sources.push(header.fcf.full_source());
                alice.complete_outbound_frame(frame.id, true).unwrap();
                bob.receive(MobileMeshRxRecord {
                    data: frame.data,
                    rssi_dbm: Some(-40),
                    lqi: None,
                    snr_cb: Some(100),
                    was_buffered: false,
                    was_acknowledged: false,
                    age_seconds: 0,
                    rx_end_ms: Some(0),
                })
                .unwrap();
            }
            if let Some(event) = alice_update.ping_events.into_iter().next() {
                assert_eq!(event.operation_id, operation);
                assert_eq!(event.outcome, MobileMeshPingOutcome::Reply);
                return (event, sources);
            }
            let bob_update = bob.poll_update();
            for frame in bob_update.outbound_frames {
                bob.complete_outbound_frame(frame.id, true).unwrap();
                alice
                    .receive(MobileMeshRxRecord {
                        data: frame.data,
                        rssi_dbm: Some(-42),
                        lqi: None,
                        snr_cb: Some(90),
                        was_buffered: false,
                        was_acknowledged: false,
                        age_seconds: 0,
                        rx_end_ms: Some(0),
                    })
                    .unwrap();
            }
            assert!(Instant::now() < deadline, "ping did not complete");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// A peer that has never heard of Alice answers her first ping, which
    /// names her in full; once it has acknowledged her, her hint does.
    #[tokio::test]
    async fn a_first_ping_names_us_in_full_and_a_stranger_answers_it() {
        let directory = tempfile::tempdir().unwrap();
        let alice_store =
            MobileCounterStore::new(directory.path().join("alice").display().to_string()).unwrap();
        let bob_store =
            MobileCounterStore::new(directory.path().join("bob").display().to_string()).unwrap();
        let alice = MobileMeshSession::start(identity(7), alice_store)
            .await
            .unwrap();
        let bob_identity = identity(9);
        let bob = MobileMeshSession::start(bob_identity.clone(), bob_store)
            .await
            .unwrap();

        let (_, first) = ping_noting_sources(&alice, &bob, address(&bob_identity), None).await;
        assert!(first.iter().all(|full| *full), "{first:?}");
        let (_, second) = ping_noting_sources(&alice, &bob, address(&bob_identity), None).await;
        assert!(second.iter().all(|full| !*full), "{second:?}");
    }

    /// The usual ping asks how it went out; a ping down an explicit path
    /// is a plain No-Op, whose answer teaches nothing about the path it
    /// tests.
    #[tokio::test]
    async fn a_ping_reads_the_way_out_and_a_path_ping_does_not() {
        let directory = tempfile::tempdir().unwrap();
        let alice_identity = identity(25);
        let bob_identity = identity(27);
        let alice_store =
            MobileCounterStore::new(directory.path().join("alice").display().to_string()).unwrap();
        let bob_store =
            MobileCounterStore::new(directory.path().join("bob").display().to_string()).unwrap();
        let alice = MobileMeshSession::start(alice_identity.clone(), alice_store)
            .await
            .unwrap();
        let bob = MobileMeshSession::start(bob_identity.clone(), bob_store)
            .await
            .unwrap();
        alice
            .register_peers(vec![stationary(address(&bob_identity))])
            .await
            .unwrap();
        bob.register_peers(vec![stationary(address(&alice_identity))])
            .await
            .unwrap();
        // A peer that has sent nothing holds no counter reservation to
        // seal a report with, and answers with a bare ack instead. Bob
        // sends first, as a peer on the air has.
        complete_ping(&bob, &alice, address(&alice_identity)).await;

        let usual = ping_along(&alice, &bob, address(&bob_identity), None).await;
        let forward = usual.forward.expect("the usual ping asks for a report");
        assert_eq!(forward.hop_count, Some(1));
        assert_eq!(
            (forward.rssi_dbm, forward.snr_centibels),
            (Some(-40), Some(100))
        );

        let direct = MobileMeshExplicitPath {
            hints: Vec::new(),
            flood_hops: 0,
        };
        let tested = ping_along(&alice, &bob, address(&bob_identity), Some(direct)).await;
        assert_eq!(tested.forward, None);
    }

    #[tokio::test]
    async fn removed_peer_re_registers_cleanly_and_traffic_still_flows() {
        let directory = tempfile::tempdir().unwrap();
        let alice_identity = identity(21);
        let bob_identity = identity(23);
        let alice_store =
            MobileCounterStore::new(directory.path().join("alice").display().to_string()).unwrap();
        let bob_store =
            MobileCounterStore::new(directory.path().join("bob").display().to_string()).unwrap();
        let alice = MobileMeshSession::start(alice_identity.clone(), alice_store)
            .await
            .unwrap();
        let bob = MobileMeshSession::start(bob_identity.clone(), bob_store)
            .await
            .unwrap();

        alice
            .register_peers(vec![stationary(address(&bob_identity))])
            .await
            .unwrap();
        bob.register_peers(vec![stationary(address(&alice_identity))])
            .await
            .unwrap();
        complete_ping(&alice, &bob, address(&bob_identity)).await;

        // Removal is idempotent—an unknown peer and a double removal are
        // both fine—and must not disturb the session.
        alice
            .remove_peers(vec![address(&bob_identity)])
            .await
            .unwrap();
        alice
            .remove_peers(vec![address(&bob_identity)])
            .await
            .unwrap();
        alice
            .remove_peers(vec![address(&alice_identity)])
            .await
            .unwrap();

        // Re-registering after removal starts from a clean slot; Bob's
        // replay state still accepts Alice because her TX counter is
        // identity-scoped and survived the peer-table churn.
        alice
            .register_peers(vec![stationary(address(&bob_identity))])
            .await
            .unwrap();
        complete_ping(&alice, &bob, address(&bob_identity)).await;
    }

    /// Watch the session's outbound side until one frame leaves.
    async fn first_outbound_frame(session: &MobileMeshSession) -> MobileMeshOutboundFrameRecord {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let update = session.poll_update();
            if let Some(frame) = update.outbound_frames.into_iter().next() {
                break frame;
            }
            assert!(Instant::now() < deadline, "no request went out");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// Keep the session's radio side moving: complete every frame it puts on
    /// the air, for as long as this is polled. Run beside a wait, because a
    /// frame left uncompleted holds the MAC borrow and with it every command
    /// and tick behind it.
    async fn complete_every_outbound_frame(session: &MobileMeshSession) {
        loop {
            for frame in session.poll_update().outbound_frames {
                session.complete_outbound_frame(frame.id, true).unwrap();
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// The ask is addressed and authenticated: one repeater's own account of
    /// its neighborhood, not a question put to the mesh at large.
    #[tokio::test]
    async fn request_peer_repeaters_page_emits_a_unicast_addressed_to_the_peer() {
        let directory = tempfile::tempdir().unwrap();
        let alice_identity = identity(51);
        let bob_identity = identity(53);
        let bob_key = *SoftwareIdentity::from_secret_bytes(&[53; 32]).public_key();
        let alice_store =
            MobileCounterStore::new(directory.path().join("alice").display().to_string()).unwrap();
        let alice = MobileMeshSession::start(alice_identity, alice_store)
            .await
            .unwrap();

        // The page never arrives—no repeater is listening—so the ask runs
        // beside a loop watching for what it put on the air, and is dropped
        // once that has been seen.
        let frame = tokio::select! {
            _ = alice.request_peer_repeaters_page(address(&bob_identity), None, Vec::new()) => {
                panic!("the page cannot arrive with nobody to answer")
            }
            frame = first_outbound_frame(&alice) => frame,
        };

        // The payload is sealed to the peer, so the frame proves addressing
        // and nothing further from outside; that the body really is command
        // ten is what the two-node mesh test decrypts and answers.
        let header = umsh_core::PacketHeader::parse(&frame.data).unwrap();
        assert_eq!(header.packet_type(), umsh_core::PacketType::Unicast);
        assert_eq!(
            header.dst,
            Some(umsh_core::NodeHint::from_public_key(&bob_key))
        );
        alice.complete_outbound_frame(frame.id, true).unwrap();

        // An unparseable address is refused before anything is sent.
        assert_eq!(
            alice
                .request_peer_repeaters_page("not an address".into(), None, Vec::new())
                .await,
            Err(MobileMeshError::InvalidPeer)
        );
    }

    /// A repeater's silence is its own problem. While a page is outstanding
    /// the worker keeps serving every other command.
    #[tokio::test]
    async fn peer_repeaters_page_does_not_block_other_commands() {
        let directory = tempfile::tempdir().unwrap();
        let alice_identity = identity(51);
        let bob_identity = identity(53);
        let carol_identity = identity(55);
        let alice_store =
            MobileCounterStore::new(directory.path().join("alice").display().to_string()).unwrap();
        let alice = MobileMeshSession::start(alice_identity, alice_store)
            .await
            .unwrap();

        let page = alice.request_peer_repeaters_page(address(&bob_identity), None, Vec::new());
        tokio::pin!(page);
        let frame = tokio::select! {
            _ = &mut page => panic!("the page cannot arrive with nobody to answer"),
            frame = first_outbound_frame(&alice) => frame,
        };
        alice.complete_outbound_frame(frame.id, true).unwrap();

        // Thirty seconds of nothing lie ahead of the page. An unrelated
        // command must not wait behind it.
        let other = tokio::select! {
            other = tokio::time::timeout(
                Duration::from_secs(5),
                alice.register_peers(vec![stationary(address(&carol_identity))]),
            ) => other,
            _ = complete_every_outbound_frame(&alice) => unreachable!(),
        };
        assert_eq!(other.expect("the worker was held by the page wait"), Ok(()));
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut page)
                .await
                .is_err(),
            "the page settled with nobody to answer it"
        );
    }

    /// Nobody answers; the asker hears that, once the page deadline passes,
    /// rather than waiting forever.
    #[tokio::test]
    async fn peer_repeaters_page_times_out_with_no_answer() {
        let directory = tempfile::tempdir().unwrap();
        let alice_identity = identity(51);
        let bob_identity = identity(53);
        let alice_store =
            MobileCounterStore::new(directory.path().join("alice").display().to_string()).unwrap();
        // Virtual time collapses the page wait once the worker is
        // idle, which it is as soon as the frame below is completed.
        let alice = MobileMeshSession::new_with_virtual_time(alice_identity, alice_store)
            .await
            .unwrap();

        let page = alice.request_peer_repeaters_page(address(&bob_identity), None, Vec::new());
        tokio::pin!(page);
        let frame = tokio::select! {
            _ = &mut page => panic!("the page cannot arrive before the request leaves"),
            frame = first_outbound_frame(&alice) => frame,
        };
        alice.complete_outbound_frame(frame.id, true).unwrap();

        let result = tokio::select! {
            result = tokio::time::timeout(Duration::from_secs(15), &mut page) => result,
            _ = complete_every_outbound_frame(&alice) => unreachable!(),
        };
        assert_eq!(
            result.expect("the page deadline never fired"),
            Err(MobileMeshError::NoAnswer)
        );
    }

    /// The wait for a page covers the distance the repeater floods it back
    /// over: as far as the ask came and a hop more, and never less than a
    /// send's usual budget.
    #[test]
    fn the_page_wait_covers_how_far_the_page_floods_back() {
        let usual = SendOptions::default().flood_hops.unwrap();
        assert_eq!(peer_repeaters_page_forwards(0), usual);
        assert_eq!(
            peer_repeaters_page_forwards(DEFAULT_FLOOD_HOPS),
            DEFAULT_FLOOD_HOPS + 1
        );
        assert_eq!(peer_repeaters_page_forwards(u8::MAX), u8::MAX);
    }

    /// The page record is the wire page, decoded: every entry option the
    /// responder may set, the whole-list count, and the cursor when there is
    /// one. The location arrives as the cell's center and precision, never
    /// as bytes the platform would have to decode.
    #[test]
    fn peer_repeaters_page_record_maps_entries_total_cursor_and_location() {
        use umsh_node::mac_command::{
            PeerRepeaterEntry, PeerRepeatersResponseBuilder, PeerRepeatersResponseView,
        };

        let location = umsh_node::location::NodeLocation::from_lat_lon(37.7749, -122.4194, 5);
        let mut builder = PeerRepeatersResponseBuilder::new(160)
            .nonce(0x1234)
            .total(7)
            .reserve_cursor(3);
        assert!(
            builder
                .try_push(&PeerRepeaterEntry {
                    hint: &[0xAA, 0xBB, 0xCC],
                    name: Some("Ridge"),
                    rssi_snr: Some((-72, umsh_hal::Snr::from_quarter_db_steps(26))),
                    last_heard_min: Some(12),
                    location: Some(location),
                    regions: &[0x78, 0x53, 0x12, 0x34],
                })
                .unwrap()
        );
        assert!(
            builder
                .try_push(&PeerRepeaterEntry {
                    hint: &[0x01, 0x02],
                    name: None,
                    rssi_snr: Some((-101, umsh_hal::Snr::from_quarter_db_steps(-9))),
                    last_heard_min: Some(u16::MAX),
                    location: None,
                    regions: &[],
                })
                .unwrap()
        );
        let paged = builder.cursor(&[0x00, 0x01, 0x02]).build().unwrap();

        let record = peer_repeaters_page_record(&PeerRepeatersResponseView::new(&paged));
        assert_eq!(record.total, Some(7));
        assert_eq!(record.next_cursor, Some(vec![0x00, 0x01, 0x02]));
        assert_eq!(record.entries.len(), 2);

        let named = &record.entries[0];
        assert_eq!(named.hint, vec![0xAA, 0xBB, 0xCC]);
        assert_eq!(named.name.as_deref(), Some("Ridge"));
        assert_eq!(named.rssi_dbm, Some(-72));
        assert_eq!(named.snr_quarter_db, Some(26));
        assert_eq!(named.last_heard_minutes, Some(12));
        assert_eq!(named.location_precision, Some(5));
        let (latitude, longitude) = location.center();
        assert_eq!(named.latitude_degrees, Some(f64::from(latitude)));
        assert_eq!(named.longitude_degrees, Some(f64::from(longitude)));
        assert_eq!(named.region_codes, vec![vec![0x78, 0x53], vec![0x12, 0x34]]);

        let heard_only = &record.entries[1];
        assert_eq!(heard_only.hint, vec![0x01, 0x02]);
        assert_eq!(heard_only.name, None);
        assert_eq!(heard_only.rssi_dbm, Some(-101));
        assert_eq!(heard_only.snr_quarter_db, Some(-9));
        assert_eq!(heard_only.last_heard_minutes, Some(u16::MAX));
        assert_eq!(heard_only.latitude_degrees, None);
        assert_eq!(heard_only.location_precision, None);
        assert!(heard_only.region_codes.is_empty());

        // A final page carries no cursor.
        let last = PeerRepeatersResponseBuilder::new(160)
            .nonce(0x1234)
            .total(0)
            .build()
            .unwrap();
        let record = peer_repeaters_page_record(&PeerRepeatersResponseView::new(&last));
        assert_eq!(record.total, Some(0));
        assert_eq!(record.next_cursor, None);
        assert!(record.entries.is_empty());
    }

    /// The tick settles what nobody is waiting for: an asker that dropped
    /// its end is forgotten silently, and one whose deadline passed is told.
    #[test]
    fn stale_page_asks_are_settled_on_tick() {
        let pages = Rc::new(RefCell::new(BTreeMap::new()));
        let peer = PublicKey([0x53; 32]);

        let (dropped_tx, dropped_rx) = oneshot::channel();
        drop(dropped_rx);
        let (expired_tx, mut expired_rx) = oneshot::channel();
        let (live_tx, mut live_rx) = oneshot::channel();
        pages.borrow_mut().insert(
            1,
            PendingPeerRepeatersPage {
                peer,
                deadline_ms: 30_000,
                response: dropped_tx,
            },
        );
        pages.borrow_mut().insert(
            2,
            PendingPeerRepeatersPage {
                peer,
                deadline_ms: 30_000,
                response: expired_tx,
            },
        );
        pages.borrow_mut().insert(
            3,
            PendingPeerRepeatersPage {
                peer,
                deadline_ms: 45_000,
                response: live_tx,
            },
        );

        service_peer_repeater_pages(&pages, 30_000);

        assert_eq!(pages.borrow().keys().copied().collect::<Vec<_>>(), vec![3]);
        assert_eq!(expired_rx.try_recv(), Ok(Err(MobileMeshError::NoAnswer)));
        assert!(live_rx.try_recv().is_err(), "a live ask was settled early");
    }

    #[tokio::test]
    async fn discover_identities_emits_one_acceptable_zero_hop_broadcast() {
        let directory = tempfile::tempdir().unwrap();
        let alice_identity = identity(31);
        let bob_identity = identity(33);
        let alice_store =
            MobileCounterStore::new(directory.path().join("alice").display().to_string()).unwrap();
        let bob_store =
            MobileCounterStore::new(directory.path().join("bob").display().to_string()).unwrap();
        let alice = MobileMeshSession::start(alice_identity.clone(), alice_store)
            .await
            .unwrap();
        let bob = MobileMeshSession::start(bob_identity.clone(), bob_store)
            .await
            .unwrap();

        alice
            .discover_identities(None, Some(0x02), None, Vec::new())
            .await
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(10);
        let frames = loop {
            let update = alice.poll_update();
            if !update.outbound_frames.is_empty() {
                break update.outbound_frames;
            }
            assert!(Instant::now() < deadline, "solicitation never went out");
            std::thread::sleep(Duration::from_millis(5));
        };
        // One broadcast, no retries, no companions.
        assert_eq!(frames.len(), 1);
        let frame = frames.into_iter().next().unwrap();
        alice.complete_outbound_frame(frame.id, true).unwrap();
        let header = umsh_core::PacketHeader::parse(&frame.data).unwrap();
        assert_eq!(header.packet_type(), umsh_core::PacketType::Broadcast);
        // Zero-hop: no flood budget for repeaters to spend.
        assert!(header.flood_hops.is_none());
        // Full source, so a stranger can unicast its identity back.
        assert!(header.fcf.full_source());

        // A bystander session consumes the solicitation without error.
        // (Whether it answers is its responder's business—the full
        // reply loop is covered separately below.)
        bob.receive(MobileMeshRxRecord {
            data: frame.data,
            rssi_dbm: Some(-40),
            lqi: None,
            snr_cb: Some(100),
            was_buffered: false,
            was_acknowledged: false,
            age_seconds: 0,
            rx_end_ms: Some(0),
        })
        .unwrap();

        // An unrestricted ask still satisfies the rule that a broadcast
        // request carries at least one filter: it gets a zero-bit
        // capability filter, which every node matches.
        alice
            .discover_identities(None, None, None, Vec::new())
            .await
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let frames = loop {
            let update = alice.poll_update();
            if !update.outbound_frames.is_empty() {
                break update.outbound_frames;
            }
            assert!(Instant::now() < deadline, "solicitation never went out");
            std::thread::sleep(Duration::from_millis(5));
        };
        assert_eq!(frames.len(), 1);
        let frame = frames.into_iter().next().unwrap();
        alice.complete_outbound_frame(frame.id, true).unwrap();
        let header = umsh_core::PacketHeader::parse(&frame.data).unwrap();
        let body = &frame.data[header.body_range.clone()];
        assert_eq!(body[0], umsh_core::PayloadType::MacCommand as u8);
        let umsh_node::MacCommand::IdentityRequest { options } =
            umsh_node::mac_command::parse(&body[1..]).unwrap()
        else {
            panic!("expected an identity request");
        };
        let has_vacuous_caps_filter = umsh_core::options::OptionDecoder::new(options)
            .filter_map(Result::ok)
            .any(|(number, value)| {
                number == umsh_node::mac_command::identity_filter::FILTER_NODE_CAPS && value == [0]
            });
        assert!(has_vacuous_caps_filter);

        // Steered at a remote vantage point and aimed at one repeater there by
        // its two-byte hint—the shape that identifies an intermediate hop.
        // The ask still goes out with no flood budget for a repeater to spend
        // on its own initiative.
        alice
            .discover_identities(
                None,
                None,
                Some(vec![0x5A, 0x5B]),
                vec![vec![0xAB, 0xCD], vec![0x12, 0x34]],
            )
            .await
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let frames = loop {
            let update = alice.poll_update();
            if !update.outbound_frames.is_empty() {
                break update.outbound_frames;
            }
            assert!(
                Instant::now() < deadline,
                "routed solicitation never went out"
            );
            std::thread::sleep(Duration::from_millis(5));
        };
        assert_eq!(frames.len(), 1);
        let frame = frames.into_iter().next().unwrap();
        alice.complete_outbound_frame(frame.id, true).unwrap();
        let header = umsh_core::PacketHeader::parse(&frame.data).unwrap();
        assert_eq!(header.packet_type(), umsh_core::PacketType::Broadcast);
        // No FHOPS field, despite the route: try_with_source_route back-fills
        // a flood budget from the route length, and any budget at all makes
        // the far end drop an unhinted solicitation.
        assert!(header.flood_hops.is_none());
        assert!(header.fcf.full_source());
        let options =
            umsh_core::ParsedOptions::extract(&frame.data, header.options_range.clone()).unwrap();
        // The route we asked for, in send order.
        let route = options
            .source_route
            .clone()
            .map(|range| frame.data[range].to_vec())
            .expect("a steered request carries a Route option");
        assert_eq!(route, vec![0xAB, 0xCD, 0x12, 0x34]);
        // And an empty trace for the repeaters to fill, which is what gives
        // the answering strangers a path home.
        let trace = options
            .trace
            .clone()
            .map(|range| frame.data[range].to_vec())
            .expect("a steered request carries a trace");
        assert!(trace.is_empty());

        // The hint filter rides as the two bytes given, and the vacuous caps
        // filter is dropped: the ask is already narrowed to one node.
        let body = &frame.data[header.body_range.clone()];
        let umsh_node::MacCommand::IdentityRequest { options } =
            umsh_node::mac_command::parse(&body[1..]).unwrap()
        else {
            panic!("expected an identity request");
        };
        let filters: Vec<_> = umsh_core::options::OptionDecoder::new(options)
            .filter_map(Result::ok)
            .map(|(number, value)| (number, value.to_vec()))
            .collect();
        assert!(filters.contains(&(
            umsh_node::mac_command::identity_filter::FILTER_NODE_HINT,
            vec![0x5A, 0x5B]
        )));
        assert!(
            !filters
                .iter()
                .any(|(number, _)| *number
                    == umsh_node::mac_command::identity_filter::FILTER_NODE_CAPS),
            "a hint-filtered ask needs no vacuous capability filter"
        );
    }

    /// Shuttle frames between `asker` and `answerer` until an identity from
    /// `answerer_address` reaches `asker`.
    fn shuttle_until_identity(
        asker: &MobileMeshSession,
        answerer: &MobileMeshSession,
        answerer_address: &str,
    ) -> MobileMeshAdvertisementRecord {
        let deliver = |to: &MobileMeshSession, data: Vec<u8>| {
            to.receive(MobileMeshRxRecord {
                data,
                rssi_dbm: Some(-40),
                lqi: None,
                snr_cb: Some(100),
                was_buffered: false,
                was_acknowledged: false,
                age_seconds: 0,
                rx_end_ms: Some(0),
            })
            .unwrap();
        };
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let asker_update = asker.poll_update();
            for frame in asker_update.outbound_frames {
                asker.complete_outbound_frame(frame.id, true).unwrap();
                deliver(answerer, frame.data);
            }
            if let Some(event) = asker_update
                .advertisement_events
                .into_iter()
                .find(|event| event.peer_address == answerer_address)
            {
                return event;
            }
            let answerer_update = answerer.poll_update();
            for frame in answerer_update.outbound_frames {
                answerer.complete_outbound_frame(frame.id, true).unwrap();
                deliver(asker, frame.data);
            }
            assert!(
                Instant::now() < deadline,
                "no identity reply reached the asker"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// A targeted Request identity reaches a peer that has never stored the
    /// asker's key: the request names the asker in full, so the peer can
    /// open it and answer.
    #[tokio::test]
    async fn a_stranger_answers_a_targeted_identity_request_end_to_end() {
        let directory = tempfile::tempdir().unwrap();
        let alice_identity = identity(25);
        let bob_identity = identity(27);
        let alice = MobileMeshSession::new_with_virtual_time(
            alice_identity,
            MobileCounterStore::new(directory.path().join("alice").display().to_string()).unwrap(),
        )
        .await
        .unwrap();
        let bob = MobileMeshSession::new_with_virtual_time(
            bob_identity.clone(),
            MobileCounterStore::new(directory.path().join("bob").display().to_string()).unwrap(),
        )
        .await
        .unwrap();
        bob.set_discoverable(true, Some("Bob's phone".into()))
            .await
            .unwrap();

        let bob_address = address(&bob_identity);
        alice.request_identity(bob_address.clone()).await.unwrap();
        let event = shuttle_until_identity(&alice, &bob, &bob_address);
        assert!(event.source_authenticated);
        let payload = umsh_node::NodeIdentityPayload::from_bytes(&event.payload).unwrap();
        assert_eq!(payload.name.as_deref(), Some("Bob's phone"));
    }

    /// A group member answers an ask by its hint from a member that has
    /// never stored its key: the answer names the member in full, so the
    /// asker can open it.
    #[tokio::test]
    async fn a_group_identity_request_reaches_an_unknown_asker_end_to_end() {
        let directory = tempfile::tempdir().unwrap();
        let alice_identity = identity(29);
        let bob_identity = identity(31);
        let alice = MobileMeshSession::new_with_virtual_time(
            alice_identity,
            MobileCounterStore::new(directory.path().join("alice").display().to_string()).unwrap(),
        )
        .await
        .unwrap();
        let bob = MobileMeshSession::new_with_virtual_time(
            bob_identity.clone(),
            MobileCounterStore::new(directory.path().join("bob").display().to_string()).unwrap(),
        )
        .await
        .unwrap();
        bob.set_discoverable(true, Some("Bob's phone".into()))
            .await
            .unwrap();
        let key = vec![0x5Du8; 32];
        let conversation = crate::group_conversation_address(key.clone()).unwrap();
        alice
            .register_groups(group_registrations(vec![key.clone()]))
            .await
            .unwrap();
        bob.register_groups(group_registrations(vec![key]))
            .await
            .unwrap();

        alice
            .request_identity_by_hint(conversation, hint_of(&bob_identity))
            .await
            .unwrap();
        let bob_address = address(&bob_identity);
        let event = shuttle_until_identity(&alice, &bob, &bob_address);
        assert!(event.source_authenticated);
        let payload = umsh_node::NodeIdentityPayload::from_bytes(&event.payload).unwrap();
        assert_eq!(payload.name.as_deref(), Some("Bob's phone"));
    }

    /// The whole discover loop between two strangers: Alice's zero-hop
    /// broadcast ask reaches Bob, Bob's default-on responder answers with
    /// a jittered authenticated unicast carrying his full source key, and
    /// Alice—who has never registered Bob—auto-registers him
    /// transiently, verifies the reply, and surfaces it as an
    /// advertisement event. This is the exact path the Discover sheet
    /// rides on hardware.
    #[tokio::test]
    async fn discover_solicitation_earns_a_stranger_reply_end_to_end() {
        let directory = tempfile::tempdir().unwrap();
        let alice_identity = identity(21);
        let bob_identity = identity(23);
        let alice_store =
            MobileCounterStore::new(directory.path().join("alice").display().to_string()).unwrap();
        let bob_store =
            MobileCounterStore::new(directory.path().join("bob").display().to_string()).unwrap();
        // Bob's reply is held for a random slice of the 30-second identity
        // response window. Virtual time collapses that wait whenever his
        // worker is otherwise idle, so the deadline below bounds the shuttle
        // loop rather than the protocol delay.
        let alice = MobileMeshSession::new_with_virtual_time(alice_identity.clone(), alice_store)
            .await
            .unwrap();
        let bob = MobileMeshSession::new_with_virtual_time(bob_identity.clone(), bob_store)
            .await
            .unwrap();
        // Bob answers under a display name; Alice should hear it back.
        bob.set_discoverable(true, Some("Bob's phone".into()))
            .await
            .unwrap();
        // And under a shared location: the responder serves the same
        // description an advertisement carries.
        bob.set_advertised_location(Some(MobileMeshSharedLocationRecord {
            latitude_degrees: 48.1173,
            longitude_degrees: 11.5167,
            precision_bytes: 5,
        }))
        .await
        .unwrap();

        alice
            .discover_identities(None, None, None, Vec::new())
            .await
            .unwrap();

        // Shuttle frames both ways until Bob's identity lands at Alice.
        let bob_address = address(&bob_identity);
        let deadline = Instant::now() + Duration::from_secs(15);
        let event = 'outer: loop {
            let alice_update = alice.poll_update();
            for frame in alice_update.outbound_frames {
                alice.complete_outbound_frame(frame.id, true).unwrap();
                bob.receive(MobileMeshRxRecord {
                    data: frame.data,
                    rssi_dbm: Some(-40),
                    lqi: None,
                    snr_cb: Some(100),
                    was_buffered: false,
                    was_acknowledged: false,
                    age_seconds: 0,
                    rx_end_ms: Some(0),
                })
                .unwrap();
            }
            for event in alice_update.advertisement_events {
                if event.peer_address == bob_address {
                    break 'outer event;
                }
            }
            let bob_update = bob.poll_update();
            for frame in bob_update.outbound_frames {
                bob.complete_outbound_frame(frame.id, true).unwrap();
                alice
                    .receive(MobileMeshRxRecord {
                        data: frame.data,
                        rssi_dbm: Some(-42),
                        lqi: None,
                        snr_cb: Some(90),
                        was_buffered: false,
                        was_acknowledged: false,
                        age_seconds: 0,
                        rx_end_ms: Some(0),
                    })
                    .unwrap();
            }
            assert!(Instant::now() < deadline, "no identity reply reached Alice");
            std::thread::sleep(Duration::from_millis(5));
        };
        // The reply is a MAC-authenticated unicast, not a broadcast the
        // platform still has to signature-check.
        assert!(event.source_authenticated);
        let payload = umsh_node::NodeIdentityPayload::from_bytes(&event.payload).unwrap();
        assert_eq!(payload.name.as_deref(), Some("Bob's phone"));
        let cell = payload
            .location
            .expect("the reply serves the shared location");
        assert_eq!(cell.precision(), 5);
        let (lat, lon) = cell.center();
        assert!((f64::from(lat) - 48.1173).abs() < 0.01);
        assert!((f64::from(lon) - 11.5167).abs() < 0.01);

        // Opting out is honored: a fresh ask earns silence from Bob.
        bob.set_discoverable(false, None).await.unwrap();
        alice
            .discover_identities(None, None, None, Vec::new())
            .await
            .unwrap();
        let quiet_until = Instant::now() + Duration::from_secs(6);
        while Instant::now() < quiet_until {
            let alice_update = alice.poll_update();
            for frame in alice_update.outbound_frames {
                alice.complete_outbound_frame(frame.id, true).unwrap();
                bob.receive(MobileMeshRxRecord {
                    data: frame.data,
                    rssi_dbm: Some(-40),
                    lqi: None,
                    snr_cb: Some(100),
                    was_buffered: false,
                    was_acknowledged: false,
                    age_seconds: 0,
                    rx_end_ms: Some(0),
                })
                .unwrap();
            }
            let bob_update = bob.poll_update();
            assert!(
                bob_update.outbound_frames.is_empty(),
                "Bob answered while not discoverable"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[tokio::test]
    async fn a_held_peer_route_is_reported_and_cleared() {
        let directory = tempfile::tempdir().unwrap();
        let alice_store =
            MobileCounterStore::new(directory.path().join("alice").display().to_string()).unwrap();
        let alice = MobileMeshSession::start(identity(11), alice_store)
            .await
            .unwrap();
        let bob = address(&identity(13));

        let path = |hints: Vec<Vec<u8>>, flood_hops| MobileMeshExplicitPath { hints, flood_hops };
        assert_eq!(
            alice
                .hold_peer_route(bob.clone(), path(vec![vec![1, 2, 3]], 1), 60_000)
                .await,
            Err(MobileMeshError::InvalidRoute)
        );
        assert_eq!(
            alice
                .hold_peer_route(bob.clone(), path(Vec::new(), 16), 60_000)
                .await,
            Err(MobileMeshError::InvalidRoute)
        );
        // Holding registers a peer nothing had registered yet, and a path
        // naming no repeaters is a direct one.
        assert!(
            alice
                .hold_peer_route(bob.clone(), path(Vec::new(), 0), 60_000)
                .await
                .unwrap()
        );
        let route = alice.peer_route(bob.clone()).await.unwrap();
        assert_eq!(route.kind, MobileMeshRouteKind::Direct);
        assert_eq!(route.hold_flood_hops, Some(0));

        assert!(
            alice
                .hold_peer_route(bob.clone(), path(vec![vec![1, 2], vec![3, 4]], 3), 60_000)
                .await
                .unwrap()
        );
        let route = alice.peer_route(bob.clone()).await.unwrap();
        assert_eq!(route.kind, MobileMeshRouteKind::Source);
        assert_eq!(route.hints, vec![vec![1, 2], vec![3, 4]]);
        assert_eq!(route.hop_count, Some(3));
        assert_eq!(route.hold_flood_hops, Some(3));
        assert!(
            route
                .hold_remaining_ms
                .is_some_and(|ms| ms > 0 && ms <= 60_000)
        );
        assert_eq!(route.fallback_acks, 0);
        assert_eq!(route.candidate_kind, None);

        // Nothing learned yet, so there is nothing to adopt and the hold
        // stays.
        assert!(!alice.adopt_learned_peer_route(bob.clone()).await.unwrap());
        assert!(
            alice
                .peer_route(bob.clone())
                .await
                .unwrap()
                .hold_remaining_ms
                .is_some()
        );

        assert!(alice.clear_peer_route(bob.clone()).await.unwrap());
        assert_eq!(
            alice.peer_route(bob).await.unwrap(),
            MobileMeshRouteRecord::unknown()
        );
    }

    #[tokio::test]
    async fn peer_route_is_visible_and_resettable() {
        let directory = tempfile::tempdir().unwrap();
        let alice_identity = identity(11);
        let bob_identity = identity(13);
        let alice_store =
            MobileCounterStore::new(directory.path().join("alice").display().to_string()).unwrap();
        let bob_store =
            MobileCounterStore::new(directory.path().join("bob").display().to_string()).unwrap();
        let alice = MobileMeshSession::start(alice_identity.clone(), alice_store)
            .await
            .unwrap();
        let bob = MobileMeshSession::start(bob_identity.clone(), bob_store)
            .await
            .unwrap();

        // A peer nobody has heard from has no route, and inspecting it must
        // not register the peer or invent one.
        assert_eq!(
            alice.peer_route(address(&bob_identity)).await.unwrap(),
            MobileMeshRouteRecord::unknown()
        );
        assert!(
            !alice
                .clear_peer_route(address(&bob_identity))
                .await
                .unwrap()
        );

        let operation = alice.ping(address(&bob_identity), None).unwrap();
        let _ = bob.ping(address(&alice_identity), None).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let alice_update = alice.poll_update();
            for frame in alice_update.outbound_frames {
                alice.complete_outbound_frame(frame.id, true).unwrap();
                bob.receive(MobileMeshRxRecord {
                    data: frame.data,
                    rssi_dbm: Some(-40),
                    lqi: None,
                    snr_cb: Some(100),
                    was_buffered: false,
                    was_acknowledged: false,
                    age_seconds: 0,
                    rx_end_ms: Some(0),
                })
                .unwrap();
            }
            if let Some(event) = alice_update.ping_events.into_iter().next() {
                assert_eq!(event.operation_id, operation);
                assert_eq!(event.outcome, MobileMeshPingOutcome::Reply);
                // Nothing forwarded it, so the only reading is alice's own.
                assert!(event.route_hints.is_empty());
                assert!(event.trace_signal.is_empty());
                assert_eq!(event.rssi_dbm, Some(-42));
                break;
            }

            let bob_update = bob.poll_update();
            for frame in bob_update.outbound_frames {
                bob.complete_outbound_frame(frame.id, true).unwrap();
                alice
                    .receive(MobileMeshRxRecord {
                        data: frame.data,
                        rssi_dbm: Some(-42),
                        lqi: None,
                        snr_cb: Some(90),
                        was_buffered: false,
                        was_acknowledged: false,
                        age_seconds: 0,
                        rx_end_ms: Some(0),
                    })
                    .unwrap();
            }
            assert!(Instant::now() < deadline, "ping did not complete");
            std::thread::sleep(Duration::from_millis(5));
        }

        // The pong carried a trace route that accumulated no hints, because
        // there is no repeater between the two. That is a direct peer—not a
        // source route naming no repeaters, which would put an empty (and
        // meaningless) SourceRoute option on every packet alice sends back.
        let route = alice.peer_route(address(&bob_identity)).await.unwrap();
        assert_eq!(route.kind, MobileMeshRouteKind::Direct);
        assert!(route.hints.is_empty());
        assert_eq!(route.flood_hops, None);

        // Resetting reports that a route was held, and leaves the peer with
        // nothing cached. A second reset has nothing left to discard.
        assert!(
            alice
                .clear_peer_route(address(&bob_identity))
                .await
                .unwrap()
        );
        assert_eq!(
            alice.peer_route(address(&bob_identity)).await.unwrap(),
            MobileMeshRouteRecord::unknown()
        );
        assert!(
            !alice
                .clear_peer_route(address(&bob_identity))
                .await
                .unwrap()
        );

        // Clearing a route must not disturb the peer's crypto state: the next
        // ping still completes, and teaches the route again.
        let operation = alice.ping(address(&bob_identity), None).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let alice_update = alice.poll_update();
            for frame in alice_update.outbound_frames {
                alice.complete_outbound_frame(frame.id, true).unwrap();
                bob.receive(MobileMeshRxRecord {
                    data: frame.data,
                    rssi_dbm: Some(-40),
                    lqi: None,
                    snr_cb: Some(100),
                    was_buffered: false,
                    was_acknowledged: false,
                    age_seconds: 0,
                    rx_end_ms: Some(0),
                })
                .unwrap();
            }
            if let Some(event) = alice_update.ping_events.into_iter().next() {
                assert_eq!(event.operation_id, operation);
                assert_eq!(event.outcome, MobileMeshPingOutcome::Reply);
                break;
            }

            let bob_update = bob.poll_update();
            for frame in bob_update.outbound_frames {
                bob.complete_outbound_frame(frame.id, true).unwrap();
                alice
                    .receive(MobileMeshRxRecord {
                        data: frame.data,
                        rssi_dbm: Some(-42),
                        lqi: None,
                        snr_cb: Some(90),
                        was_buffered: false,
                        was_acknowledged: false,
                        age_seconds: 0,
                        rx_end_ms: Some(0),
                    })
                    .unwrap();
            }
            assert!(
                Instant::now() < deadline,
                "ping after reset did not complete"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            alice.peer_route(address(&bob_identity)).await.unwrap().kind,
            MobileMeshRouteKind::Direct
        );
    }

    #[tokio::test]
    async fn a_broadcast_advertisement_is_authenticated_by_its_frame() {
        let directory = tempfile::tempdir().unwrap();
        let alice_identity = identity(21);
        let bob_identity = identity(23);
        let alice_store =
            MobileCounterStore::new(directory.path().join("alice").display().to_string()).unwrap();
        let bob_store =
            MobileCounterStore::new(directory.path().join("bob").display().to_string()).unwrap();
        let alice = MobileMeshSession::start(alice_identity.clone(), alice_store)
            .await
            .unwrap();
        let bob = MobileMeshSession::start(bob_identity, bob_store)
            .await
            .unwrap();

        // The signed bundle used for QR/URI sharing verifies out of band.
        let bundle = alice
            .sign_identity_bundle(Some("Alice's Phone".to_owned()), Some(1_760_000_000))
            .await
            .unwrap();
        let record = crate::decode_node_identity(address(&alice_identity), bundle.clone()).unwrap();
        assert_eq!(record.signature, crate::IdentitySignatureState::Valid);
        assert_eq!(record.name.as_deref(), Some("Alice's Phone"));
        assert_eq!(record.role_code, umsh_node::NodeRole::Chat.as_byte());
        let uri = crate::node_uri_with_identity(address(&alice_identity), bundle).unwrap();
        assert!(
            crate::inspect_node_uri(uri)
                .unwrap()
                .identity_payload
                .is_some()
        );

        alice
            .advertise_identity(Some("Alice's Phone".to_owned()), None)
            .await
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            for frame in alice.poll_update().outbound_frames {
                let header = umsh_core::PacketHeader::parse(&frame.data).unwrap();
                assert!(header.signature().is_some(), "the frame is signed");
                alice.complete_outbound_frame(frame.id, true).unwrap();
                bob.receive(MobileMeshRxRecord {
                    data: frame.data,
                    rssi_dbm: Some(-50),
                    lqi: None,
                    snr_cb: None,
                    was_buffered: false,
                    was_acknowledged: false,
                    age_seconds: 0,
                    rx_end_ms: Some(0),
                })
                .unwrap();
            }
            let bob_update = bob.poll_update();
            // Presence is reported for the same frame, independently of what
            // it carried: this is the only signal a payload-free beacon
            // produces, so it must not be conditional on a payload.
            let heard = bob_update.peer_heard_events;
            if let Some(event) = bob_update.advertisement_events.into_iter().next() {
                assert_eq!(
                    heard.iter().find_map(|record| record.peer_address.clone()),
                    Some(address(&alice_identity)),
                    "the frame that carried the advertisement also reported presence"
                );
                assert_eq!(event.peer_address, address(&alice_identity));
                // The frame's signature authenticates the sender, so the
                // bundle needs none of its own.
                assert!(event.source_authenticated);
                let received =
                    crate::decode_node_identity(event.peer_address, event.payload).unwrap();
                assert_eq!(received.signature, crate::IdentitySignatureState::Unsigned);
                assert_eq!(received.name.as_deref(), Some("Alice's Phone"));
                break;
            }
            assert!(Instant::now() < deadline, "advertisement not received");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// An advertisement delivered behind a newer one from the same phone
    /// may carry older details than the platform keeps, and the record
    /// cannot say "fill only", so it is never surfaced.
    #[tokio::test]
    async fn a_late_advertisement_is_not_surfaced() {
        let directory = tempfile::tempdir().unwrap();
        let alice_identity = identity(25);
        let bob_identity = identity(27);
        let alice_store =
            MobileCounterStore::new(directory.path().join("alice").display().to_string()).unwrap();
        let bob_store =
            MobileCounterStore::new(directory.path().join("bob").display().to_string()).unwrap();
        let alice = MobileMeshSession::start(alice_identity.clone(), alice_store)
            .await
            .unwrap();
        let bob = MobileMeshSession::start(bob_identity, bob_store)
            .await
            .unwrap();

        let mut sent = Vec::new();
        for name in ["First", "Second", "Third"] {
            alice
                .advertise_identity(Some(name.to_owned()), None)
                .await
                .unwrap();
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                if let Some(frame) = alice.poll_update().outbound_frames.into_iter().next() {
                    alice.complete_outbound_frame(frame.id, true).unwrap();
                    sent.push(frame.data);
                    break;
                }
                assert!(Instant::now() < deadline, "advertisement never queued");
                std::thread::sleep(Duration::from_millis(5));
            }
        }

        let mut surfaced = Vec::new();
        for index in [0, 2, 1] {
            bob.receive(MobileMeshRxRecord {
                data: sent[index].clone(),
                rssi_dbm: Some(-50),
                lqi: None,
                snr_cb: None,
                was_buffered: false,
                was_acknowledged: false,
                age_seconds: 0,
                rx_end_ms: Some(0),
            })
            .unwrap();
            // Each frame is taken in before the next arrives.
            let deadline = Instant::now() + Duration::from_millis(500);
            while Instant::now() < deadline {
                for event in bob.poll_update().advertisement_events {
                    surfaced.push(
                        crate::decode_node_identity(event.peer_address, event.payload)
                            .unwrap()
                            .name,
                    );
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        assert_eq!(
            surfaced,
            [Some("First".to_owned()), Some("Third".to_owned())]
        );
    }

    /// The location policy in one pass: a shared cell rides every live
    /// advertisement, never the durable QR/URI bundle, and clearing it
    /// removes it from the next send rather than lingering.
    #[tokio::test]
    async fn a_shared_location_rides_adverts_but_never_the_durable_bundle() {
        let directory = tempfile::tempdir().unwrap();
        let alice_identity = identity(51);
        let bob_identity = identity(53);
        let alice_store =
            MobileCounterStore::new(directory.path().join("alice").display().to_string()).unwrap();
        let bob_store =
            MobileCounterStore::new(directory.path().join("bob").display().to_string()).unwrap();
        let alice = MobileMeshSession::start(alice_identity.clone(), alice_store)
            .await
            .unwrap();
        let bob = MobileMeshSession::start(bob_identity, bob_store)
            .await
            .unwrap();

        alice
            .set_advertised_location(Some(MobileMeshSharedLocationRecord {
                latitude_degrees: 37.774_929,
                longitude_degrees: -122.419_416,
                precision_bytes: 5,
            }))
            .await
            .unwrap();

        // The durable bundle stays location-free while a location is live:
        // it outlives the moment and travels wherever the QR is pasted.
        let bundle = alice
            .sign_identity_bundle(Some("Alice's Phone".to_owned()), None)
            .await
            .unwrap();
        let record = crate::decode_node_identity(address(&alice_identity), bundle).unwrap();
        assert_eq!(record.signature, crate::IdentitySignatureState::Valid);
        assert!(
            record.latitude.is_none(),
            "a QR bundle never places its owner"
        );

        // One advertisement while sharing, one after clearing.
        let mut received = Vec::new();
        for share in [true, false] {
            if !share {
                alice.set_advertised_location(None).await.unwrap();
            }
            alice.advertise_identity(None, None).await.unwrap();
            let deadline = Instant::now() + Duration::from_secs(10);
            'advert: loop {
                for frame in alice.poll_update().outbound_frames {
                    alice.complete_outbound_frame(frame.id, true).unwrap();
                    bob.receive(MobileMeshRxRecord {
                        data: frame.data,
                        rssi_dbm: Some(-50),
                        lqi: None,
                        snr_cb: None,
                        was_buffered: false,
                        was_acknowledged: false,
                        age_seconds: 0,
                        rx_end_ms: Some(0),
                    })
                    .unwrap();
                }
                let events = bob.poll_update().advertisement_events;
                if let Some(event) = events.into_iter().next() {
                    received.push(
                        crate::decode_node_identity(event.peer_address, event.payload).unwrap(),
                    );
                    break 'advert;
                }
                assert!(Instant::now() < deadline, "advertisement not received");
                std::thread::sleep(Duration::from_millis(5));
            }
        }

        let shared = &received[0];
        assert_eq!(shared.location_precision, Some(5));
        assert!((shared.latitude.unwrap() - 37.774_929).abs() < 0.01);
        assert!((shared.longitude.unwrap() + 122.419_416).abs() < 0.01);
        // Clearing is complete: the next advertisement places nobody.
        assert!(received[1].latitude.is_none());
    }

    /// The refusals: a coordinate that names no place, at either end of
    /// the record, never reaches the worker.
    #[test]
    fn a_location_that_names_no_place_is_refused() {
        let valid = MobileMeshSharedLocationRecord {
            latitude_degrees: 37.774_929,
            longitude_degrees: -122.419_416,
            precision_bytes: 5,
        };
        for broken in [
            // Precision zero encodes "unspecified", which the API spells
            // `None`; a record saying both is a confusion to reject.
            MobileMeshSharedLocationRecord {
                precision_bytes: 0,
                ..valid
            },
            MobileMeshSharedLocationRecord {
                precision_bytes: MAX_PRECISION + 1,
                ..valid
            },
            MobileMeshSharedLocationRecord {
                latitude_degrees: 90.1,
                ..valid
            },
            MobileMeshSharedLocationRecord {
                longitude_degrees: -180.1,
                ..valid
            },
            MobileMeshSharedLocationRecord {
                latitude_degrees: f64::NAN,
                ..valid
            },
        ] {
            assert!(matches!(
                disclosed_cell(broken),
                Err(MobileMeshError::InvalidLocation)
            ));
        }
        let cell = disclosed_cell(valid).unwrap();
        assert_eq!(cell.precision(), 5);
    }

    /// A beacon carries no payload at all, so what reaches a listener is
    /// presence and a trace—never an advertisement.
    #[tokio::test]
    async fn a_beacon_reports_presence_and_carries_nothing() {
        let directory = tempfile::tempdir().unwrap();
        let alice_identity = identity(31);
        let bob_identity = identity(33);
        let alice_store =
            MobileCounterStore::new(directory.path().join("alice").display().to_string()).unwrap();
        let bob_store =
            MobileCounterStore::new(directory.path().join("bob").display().to_string()).unwrap();
        let alice = MobileMeshSession::start(alice_identity.clone(), alice_store)
            .await
            .unwrap();
        let bob = MobileMeshSession::start(bob_identity, bob_store)
            .await
            .unwrap();

        alice.send_beacon().await.unwrap();

        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            for frame in alice.poll_update().outbound_frames {
                let header = umsh_core::PacketHeader::parse(&frame.data).unwrap();
                assert!(header.is_beacon(), "a beacon carries no body");
                let options =
                    umsh_core::ParsedOptions::extract(&frame.data, header.options_range.clone())
                        .unwrap();
                assert!(options.trace.is_some());
                alice.complete_outbound_frame(frame.id, true).unwrap();
                bob.receive(MobileMeshRxRecord {
                    data: frame.data,
                    rssi_dbm: Some(-50),
                    lqi: None,
                    snr_cb: None,
                    was_buffered: false,
                    was_acknowledged: false,
                    age_seconds: 0,
                    rx_end_ms: Some(0),
                })
                .unwrap();
            }
            let bob_update = bob.poll_update();
            assert!(
                bob_update.advertisement_events.is_empty(),
                "an empty beacon identifies nobody"
            );
            if let Some(heard) = bob_update.peer_heard_events.into_iter().next() {
                // Hint-only, not a full key: a beacon is the cheapest
                // thing this phone can say, and the 29 bytes a key costs
                // buy nothing a listener who already knows it needs.
                assert_eq!(heard.peer_address, None);
                assert_eq!(heard.node_hint, Some(hint_of(&alice_identity)));
                assert!(!heard.source_authenticated);
                break;
            }
            assert!(Instant::now() < deadline, "beacon not received");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// The two advertisement paths differ only in reach: a manual one
    /// floods and traces so a stranger can find its way back, a scheduled
    /// one restates to whoever can already hear this phone.
    #[tokio::test]
    async fn a_scheduled_advertisement_stays_with_the_neighbors() {
        let directory = tempfile::tempdir().unwrap();
        let local_identity = identity(41);
        let store =
            MobileCounterStore::new(directory.path().join("local").display().to_string()).unwrap();
        let session = MobileMeshSession::start(local_identity, store)
            .await
            .unwrap();

        session
            .advertise_identity_scheduled(Some("Phone".to_owned()), None)
            .await
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let frames = session.poll_update().outbound_frames;
            if let Some(frame) = frames.into_iter().next() {
                let header = umsh_core::PacketHeader::parse(&frame.data).unwrap();
                assert!(
                    header.flood_hops.is_none(),
                    "a scheduled advertisement is not flooded"
                );
                let options =
                    umsh_core::ParsedOptions::extract(&frame.data, header.options_range.clone())
                        .unwrap();
                assert!(options.trace.is_none());
                assert!(header.signature().is_some(), "the frame is signed");
                assert!(
                    header.fcf.full_source(),
                    "the signature is only checkable against the key"
                );
                session.complete_outbound_frame(frame.id, true).unwrap();
                break;
            }
            assert!(Instant::now() < deadline, "advertisement never queued");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// A new ping to a peer cancels the one still waiting, whose operation
    /// ends at once; the new one waits until the MAC gives up on it.
    #[tokio::test]
    async fn a_new_ping_cancels_the_one_still_waiting() {
        let directory = tempfile::tempdir().unwrap();
        let local_identity = identity(63);
        let silent_peer = identity(64);
        let store =
            MobileCounterStore::new(directory.path().join("repeat").display().to_string()).unwrap();
        let session = MobileMeshSession::new_with_virtual_time(local_identity, store)
            .await
            .unwrap();
        let first = session.ping(address(&silent_peer), None).unwrap();
        let second = session.ping(address(&silent_peer), None).unwrap();

        let deadline = Instant::now() + Duration::from_secs(5);
        let mut ended = Vec::new();
        while ended.len() < 2 {
            let update = session.poll_update();
            for frame in update.outbound_frames {
                session.complete_outbound_frame(frame.id, true).unwrap();
            }
            ended.extend(
                update
                    .ping_events
                    .into_iter()
                    .map(|event| (event.operation_id, event.outcome)),
            );
            assert!(Instant::now() < deadline, "the pings never ended");
            std::thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(
            ended,
            vec![
                (first, MobileMeshPingOutcome::Canceled),
                (second, MobileMeshPingOutcome::TimedOut),
            ]
        );
    }

    /// A frame that met a busy channel comes back from the MAC, the same
    /// one, until it is sent or the MAC gives it up. The session goes on
    /// either way.
    #[tokio::test]
    async fn a_busy_channel_is_tried_again_by_the_mac() {
        let directory = tempfile::tempdir().unwrap();
        let store =
            MobileCounterStore::new(directory.path().join("busy").display().to_string()).unwrap();
        let session = MobileMeshSession::new_with_virtual_time(identity(67), store)
            .await
            .unwrap();
        let peer = identity(68);
        let next_frame = || {
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                if let Some(frame) = session.poll_update().outbound_frames.into_iter().next() {
                    return frame;
                }
                assert!(Instant::now() < deadline, "no frame came");
                std::thread::sleep(Duration::from_millis(2));
            }
        };
        session.ping(address(&peer), None).unwrap();
        let first = next_frame();
        session
            .finish_outbound_frame(first.id, TransmitOutcome::ChannelBusy)
            .unwrap();
        for _ in 2..umsh_mac::MAX_CAD_ATTEMPTS {
            let again = next_frame();
            assert_eq!(again.data, first.data);
            session
                .finish_outbound_frame(again.id, TransmitOutcome::ChannelBusy)
                .unwrap();
        }
        let last = next_frame();
        session
            .finish_outbound_frame(last.id, TransmitOutcome::ChannelBusy)
            .unwrap();

        session.ping(address(&peer), None).unwrap();
        let other = next_frame();
        assert_ne!(other.data, first.data, "the first was given up");
        session
            .finish_outbound_frame(other.id, TransmitOutcome::Sent)
            .unwrap();
    }

    /// A frame the platform never reports on fails at the completion
    /// timeout instead of holding the MAC: the operation that sent it ends,
    /// its ticket is retired, and the next send reaches the platform.
    #[tokio::test]
    async fn a_transmit_the_platform_never_completes_fails_instead_of_wedging() {
        let directory = tempfile::tempdir().unwrap();
        let local_identity = identity(65);
        let silent_peer = identity(66);
        let store =
            MobileCounterStore::new(directory.path().join("stuck").display().to_string()).unwrap();
        let session = MobileMeshSession::new_with_virtual_time_and_completion_timeout(
            local_identity,
            store,
            Duration::from_secs(35),
        )
        .await
        .unwrap();
        let first = session.ping(address(&silent_peer), None).unwrap();

        // Never completed: the platform has lost this frame.
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut stuck = None;
        loop {
            let update = session.poll_update();
            if stuck.is_none() {
                stuck = update.outbound_frames.first().map(|frame| frame.id);
            }
            if update
                .ping_events
                .iter()
                .any(|event| event.operation_id == first)
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "an uncompleted transmit wedged the session"
            );
            std::thread::sleep(Duration::from_millis(2));
        }
        let stuck = stuck.expect("the ping's frame reached the platform");
        assert!(
            session.complete_outbound_frame(stuck, true).is_err(),
            "a report after the timeout finds no ticket"
        );

        // Arriving is the point; completing it would race this frame's own
        // virtual-time deadline from this real-time thread.
        session.ping(address(&silent_peer), None).unwrap();
        loop {
            if !session.poll_update().outbound_frames.is_empty() {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "nothing reached the platform after the timeout"
            );
            std::thread::sleep(Duration::from_millis(2));
        }

        // The platform's own watchdog now reports the long-gone frame as
        // failed. It belongs to no frame in flight, so it fails nothing.
        assert!(session.complete_outbound_frame(stuck, false).is_err());
        assert!(
            !session
                .transmit_completions
                .poisoned
                .load(std::sync::atomic::Ordering::SeqCst),
            "a late failure report failed the frame now in flight"
        );
    }

    /// The virtual-time seam: with the worker runtime's clock paused, the
    /// MAC's acknowledgment timeout, seconds long, resolves in wall-clock
    /// milliseconds. This is the harness for exercising MAC ACK timeouts,
    /// repair timers, and retry cadences deterministically without real
    /// sleeps.
    #[tokio::test]
    async fn virtual_time_fast_forwards_protocol_timeouts() {
        let directory = tempfile::tempdir().unwrap();
        let local_identity = identity(61);
        let silent_peer = identity(62);
        let store = MobileCounterStore::new(directory.path().join("virtual").display().to_string())
            .unwrap();
        let session = MobileMeshSession::new_with_virtual_time(local_identity, store)
            .await
            .unwrap();
        let started = Instant::now();
        let operation = session.ping(address(&silent_peer), None).unwrap();

        let deadline = started + Duration::from_secs(5);
        loop {
            let update = session.poll_update();
            for frame in update.outbound_frames {
                session.complete_outbound_frame(frame.id, true).unwrap();
            }
            if let Some(event) = update.ping_events.into_iter().next() {
                assert_eq!(event.operation_id, operation);
                assert_eq!(event.outcome, MobileMeshPingOutcome::TimedOut);
                break;
            }
            assert!(
                Instant::now() < deadline,
                "virtual-time ping timeout never fired"
            );
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "a virtual timeout must not take real-time seconds"
        );
    }

    #[tokio::test]
    async fn silent_peer_completes_with_timeout_event() {
        let directory = tempfile::tempdir().unwrap();
        let local_identity = identity(11);
        let silent_peer = identity(13);
        let store =
            MobileCounterStore::new(directory.path().join("local").display().to_string()).unwrap();
        // The MAC ends a ping nobody answers, in its own time: virtual, so
        // that its acknowledgment timeout does not take real seconds.
        let session = MobileMeshSession::new_with_virtual_time(local_identity, store)
            .await
            .unwrap();
        let operation = session.ping(address(&silent_peer), None).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);

        loop {
            let update = session.poll_update();
            for frame in update.outbound_frames {
                session.complete_outbound_frame(frame.id, true).unwrap();
            }
            if let Some(event) = update.ping_events.into_iter().next() {
                assert_eq!(event.operation_id, operation);
                assert_eq!(event.outcome, MobileMeshPingOutcome::TimedOut);
                assert_eq!(event.round_trip_milliseconds, None);
                assert_eq!(event.hop_count, None);
                assert!(event.route_hints.is_empty());
                assert_eq!(event.rssi_dbm, None);
                break;
            }
            assert!(Instant::now() < deadline, "silent ping never timed out");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// A full queue drops what comes next, counts it, and says so once.
    #[test]
    fn a_full_queue_drops_and_reports_it() {
        let wake = Arc::new(WakeSignal::new());
        let dropped = Arc::new(Dropped::new());
        let (tx, rx) = notifying_channel::<u32>(2, &wake, &dropped, Dropped::PINGS);
        assert!(tx.send(1).is_ok());
        assert!(tx.send(2).is_ok());
        assert!(matches!(tx.send(3), Err(std_mpsc::TrySendError::Full(3))));
        assert_eq!(
            dropped.report(),
            ["dropped 1 ping reports: the queue was full"]
        );
        assert!(dropped.report().is_empty());
        assert_eq!(rx.lock().unwrap().try_iter().collect::<Vec<_>>(), [1, 2]);
    }

    /// A sender heard again between polls is reported once, authenticated
    /// if any of its frames was; past the cap, new senders are counted.
    #[test]
    fn heard_senders_coalesce_and_are_bounded() {
        let wake = Arc::new(WakeSignal::new());
        let dropped = Arc::new(Dropped::new());
        let heard = HeardSlot::new(&wake, &dropped);
        let record = |n: usize, authenticated| MobileMeshPeerHeardRecord {
            peer_address: None,
            node_hint: Some(n.to_be_bytes()[5..].to_vec()),
            source_authenticated: authenticated,
        };
        heard.hear(record(1, false));
        heard.hear(record(1, true));
        heard.hear(record(1, false));
        assert_eq!(heard.take(), [record(1, true)]);
        assert!(heard.take().is_empty());

        for n in 0..=HEARD_MAX {
            heard.hear(record(n, false));
        }
        assert_eq!(heard.take().len(), HEARD_MAX);
        assert_eq!(
            dropped.report(),
            ["dropped 1 heard senders: the queue was full"]
        );
    }

    /// A declared failure reaches the worker however many are declared
    /// before it looks, and once it has looked, no stale one remains.
    #[tokio::test]
    async fn a_declared_failure_is_taken_once() {
        let completions = BridgeTransmitCompletions::new(None);
        completions.poison();
        completions.poison();
        tokio::time::timeout(Duration::from_secs(1), completions.failure_declared())
            .await
            .expect("the failure was declared");
        assert!(
            tokio::time::timeout(Duration::from_millis(50), completions.failure_declared())
                .await
                .is_err(),
            "two declarations before the worker looked are one failure"
        );
    }

    struct TestWakeListener {
        signal: std_mpsc::Sender<()>,
    }

    impl MobileMeshWakeListener for TestWakeListener {
        fn on_update_pending(&self) {
            let _ = self.signal.send(());
        }
    }

    /// The wake listener replaces platform-side polling: it must fire when
    /// data becomes pending without any poll_update call, coalesce while
    /// pending, and re-arm after each drain.
    #[tokio::test]
    async fn wake_listener_fires_on_pending_data_and_rearms_after_drain() {
        let directory = tempfile::tempdir().unwrap();
        let local_identity = identity(63);
        let silent_peer = identity(64);
        let store =
            MobileCounterStore::new(directory.path().join("wake").display().to_string()).unwrap();
        // Virtual time, so that the MAC's acknowledgment timeout, which is
        // what ends the ping, does not take real seconds.
        let session = MobileMeshSession::new_with_virtual_time(local_identity, store)
            .await
            .unwrap();
        let (signal, wakes) = std_mpsc::channel();
        session.set_wake_listener(Arc::new(TestWakeListener { signal }));

        // The ping's outbound frame must announce itself with no polling.
        let operation = session.ping(address(&silent_peer), None).unwrap();
        wakes
            .recv_timeout(Duration::from_secs(5))
            .expect("no wake for the outbound ping frame");

        let update = session.poll_update();
        assert!(
            !update.outbound_frames.is_empty(),
            "wake fired but nothing was pending"
        );
        for frame in update.outbound_frames {
            session.complete_outbound_frame(frame.id, true).unwrap();
        }

        // The drain re-armed the signal: what the MAC does next, a
        // retransmission or giving up, must produce a second wake.
        wakes
            .recv_timeout(Duration::from_secs(5))
            .expect("no wake after the drain");
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let update = session.poll_update();
            for frame in update.outbound_frames {
                session.complete_outbound_frame(frame.id, true).unwrap();
            }
            if let Some(event) = update.ping_events.into_iter().next() {
                assert_eq!(event.operation_id, operation);
                assert_eq!(event.outcome, MobileMeshPingOutcome::TimedOut);
                break;
            }
            assert!(Instant::now() < deadline, "timeout event never surfaced");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// A listener registered after data is already pending is told
    /// immediately instead of waiting for the next protocol event.
    #[tokio::test]
    async fn wake_listener_registered_late_fires_for_already_pending_data() {
        let directory = tempfile::tempdir().unwrap();
        let local_identity = identity(65);
        let silent_peer = identity(66);
        let store =
            MobileCounterStore::new(directory.path().join("wake-late").display().to_string())
                .unwrap();
        let session = MobileMeshSession::start(local_identity, store)
            .await
            .unwrap();

        session.ping(address(&silent_peer), None).unwrap();
        // Give the worker time to enqueue the outbound frame first; even if
        // it loses this race, the enqueue itself fires the listener, so the
        // assertion below holds either way.
        std::thread::sleep(Duration::from_millis(200));

        let (signal, wakes) = std_mpsc::channel();
        session.set_wake_listener(Arc::new(TestWakeListener { signal }));
        wakes
            .recv_timeout(Duration::from_secs(5))
            .expect("late-registered listener never fired");
        assert!(!session.poll_update().outbound_frames.is_empty());
    }

    #[tokio::test]
    async fn chat_checkpoint_batch_gates_transmission_and_delivers_owned_mutation() {
        let directory = tempfile::tempdir().unwrap();
        let alice_identity = identity(21);
        let bob_identity = identity(22);
        let alice_root = directory.path().join("chat-alice");
        let alice_store = MobileCounterStore::new(alice_root.display().to_string()).unwrap();
        let bob_store =
            MobileCounterStore::new(directory.path().join("chat-bob").display().to_string())
                .unwrap();
        let alice = MobileMeshSession::start(alice_identity.clone(), alice_store)
            .await
            .unwrap();
        let bob = MobileMeshSession::start(bob_identity.clone(), bob_store)
            .await
            .unwrap();
        let alice_address = address(&alice_identity);
        alice
            .register_peers(vec![stationary(address(&bob_identity))])
            .await
            .unwrap();
        bob.register_peers(vec![stationary(alice_address.clone())])
            .await
            .unwrap();

        let batch = alice
            .compose_text(address(&bob_identity), 77, "hello from Rust".to_owned())
            .await
            .unwrap();
        assert_eq!(
            batch.checkpoint.conversation_address,
            address(&bob_identity)
        );
        assert!(!batch.archives.is_empty());
        assert_eq!(batch.mutations.len(), 1);
        assert_eq!(batch.mutations[0].body.as_deref(), Some("hello from Rust"));
        assert_eq!(batch.mutations[0].fragment_count, Some(1));
        assert_eq!(
            alice
                .compose_text(address(&bob_identity), 78, "second".to_owned())
                .await,
            Err(MobileMeshError::OperationInProgress)
        );
        assert!(alice.poll_update().outbound_frames.is_empty());
        assert!(
            !alice_root.exists(),
            "compose alone must not touch counters"
        );

        alice.commit_chat_batch(batch.batch_id).await.unwrap();
        assert!(alice_root.exists());

        // First-contact counter synchronization plus the acknowledged fragment
        // pipeline can cross several scheduler ticks under loaded CI.
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let alice_update = alice.poll_update();
            for frame in alice_update.outbound_frames {
                alice.complete_outbound_frame(frame.id, true).unwrap();
                bob.receive(MobileMeshRxRecord {
                    data: frame.data,
                    rssi_dbm: Some(-55),
                    lqi: Some(200),
                    snr_cb: Some(70),
                    was_buffered: false,
                    was_acknowledged: false,
                    age_seconds: 0,
                    rx_end_ms: Some(0),
                })
                .unwrap();
            }
            let bob_update = bob.poll_update();
            let bob_chat = chat_effects(&bob);
            for frame in bob_update.outbound_frames.iter().cloned() {
                bob.complete_outbound_frame(frame.id, true).unwrap();
                alice
                    .receive(MobileMeshRxRecord {
                        data: frame.data,
                        rssi_dbm: Some(-55),
                        lqi: Some(200),
                        snr_cb: Some(70),
                        was_buffered: false,
                        was_acknowledged: false,
                        age_seconds: 0,
                        rx_end_ms: Some(0),
                    })
                    .unwrap();
            }
            if let Some(mutation) = bob_chat.mutations.first() {
                assert_eq!(mutation.body.as_deref(), Some("hello from Rust"));
                assert_eq!(
                    mutation.sender_address.as_deref(),
                    Some(alice_address.as_str())
                );
                assert_eq!(
                    mutation.direction,
                    Some(crate::MobileChatDirection::Inbound)
                );
                break;
            }
            assert!(Instant::now() < deadline, "chat frame did not arrive");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[tokio::test]
    async fn fragmented_chat_message_crosses_mobile_radio_bridge() {
        let directory = tempfile::tempdir().unwrap();
        let alice_identity = identity(31);
        let bob_identity = identity(32);
        let alice_store =
            MobileCounterStore::new(directory.path().join("long-alice").display().to_string())
                .unwrap();
        let bob_store =
            MobileCounterStore::new(directory.path().join("long-bob").display().to_string())
                .unwrap();
        let alice = MobileMeshSession::start(alice_identity.clone(), alice_store)
            .await
            .unwrap();
        let bob = MobileMeshSession::start(bob_identity.clone(), bob_store)
            .await
            .unwrap();
        let alice_address = address(&alice_identity);
        let bob_address = address(&bob_identity);
        alice
            .register_peers(vec![stationary(bob_address.clone())])
            .await
            .unwrap();
        bob.register_peers(vec![stationary(alice_address.clone())])
            .await
            .unwrap();

        let body = "fragmented mobile message ".repeat(16);
        let batch = alice
            .compose_text(bob_address, 91, body.clone())
            .await
            .unwrap();
        let fragment_count = usize::from(batch.mutations[0].fragment_count.unwrap_or(1));
        assert!(fragment_count > 1);
        alice.commit_chat_batch(batch.batch_id).await.unwrap();

        // First-contact counter synchronization plus the acknowledged fragment
        // pipeline can cross several scheduler ticks under loaded CI.
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut outbound_lengths = Vec::new();
        let mut return_lengths = Vec::new();
        let mut receiver_complete = false;
        let mut sender_delivered = false;
        loop {
            let alice_update = alice.poll_update();
            let alice_chat = chat_effects(&alice);
            let alice_frames = alice_update.outbound_frames;
            assert!(
                alice_frames.len() <= 1,
                "the mobile bridge must wait for physical TX completion"
            );
            for frame in alice_frames {
                outbound_lengths.push(frame.data.len());
                alice.complete_outbound_frame(frame.id, true).unwrap();
                bob.receive(MobileMeshRxRecord {
                    data: frame.data,
                    rssi_dbm: Some(-55),
                    lqi: Some(200),
                    snr_cb: Some(70),
                    was_buffered: false,
                    was_acknowledged: false,
                    age_seconds: 0,
                    rx_end_ms: Some(0),
                })
                .unwrap();
            }
            sender_delivered |= alice_chat
                .deliveries
                .iter()
                .any(|delivery| delivery.state == MobileChatDeliveryState::Acknowledged);
            let bob_update = bob.poll_update();
            let bob_chat = chat_effects(&bob);
            for frame in bob_update.outbound_frames.iter().cloned() {
                return_lengths.push(frame.data.len());
                bob.complete_outbound_frame(frame.id, true).unwrap();
                alice
                    .receive(MobileMeshRxRecord {
                        data: frame.data,
                        rssi_dbm: Some(-55),
                        lqi: Some(200),
                        snr_cb: Some(70),
                        was_buffered: false,
                        was_acknowledged: false,
                        age_seconds: 0,
                        rx_end_ms: Some(0),
                    })
                    .unwrap();
            }
            if let Some(mutation) = bob_chat
                .mutations
                .iter()
                .find(|mutation| mutation.complete == Some(true))
            {
                assert_eq!(mutation.body.as_deref(), Some(body.as_str()));
                receiver_complete = true;
            }
            if receiver_complete && sender_delivered {
                assert!(
                    outbound_lengths.len() <= fragment_count * 2 + 4,
                    "fragment delivery was unexpectedly amplified: {outbound_lengths:?}"
                );
                break;
            }
            assert!(
                Instant::now() < deadline,
                "fragmented chat did not complete at both endpoints; receiver_complete={receiver_complete}, sender_delivered={sender_delivered}, outbound lengths: {outbound_lengths:?}; return lengths: {return_lengths:?}"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[tokio::test]
    async fn ulcp_link_failure_terminates_pending_chat_delivery() {
        let directory = tempfile::tempdir().unwrap();
        let local_identity = identity(41);
        let peer_identity = identity(42);
        let store =
            MobileCounterStore::new(directory.path().join("failed-send").display().to_string())
                .unwrap();
        let session = MobileMeshSession::start(local_identity, store)
            .await
            .unwrap();
        session
            .register_peers(vec![stationary(address(&peer_identity))])
            .await
            .unwrap();
        let batch = session
            .compose_text(address(&peer_identity), 17, "will fail".into())
            .await
            .unwrap();
        session.commit_chat_batch(batch.batch_id).await.unwrap();
        session.fail_outbound_transmissions().unwrap();

        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            session.poll_update();
            let chat = chat_effects(&session);
            // Unconfirmed, or undelivered if it never left for the radio.
            if chat.deliveries.iter().any(|delivery| {
                matches!(
                    delivery.state,
                    MobileChatDeliveryState::Failed | MobileChatDeliveryState::Undelivered
                )
            }) {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "link failure did not terminate chat delivery"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// A ULCP-link failure declared while one fragment awaits physical
    /// TX completion must also stop the fragments queued behind it in the
    /// MAC: without the poisoned window, the drain loop keeps handing them
    /// to the platform after `fail_all` bumps the generation, so a single
    /// BLE hiccup fans out into several wasted physical transmissions.
    #[tokio::test]
    async fn mid_batch_failure_suppresses_fragments_queued_behind_the_blocked_one() {
        let directory = tempfile::tempdir().unwrap();
        let alice_identity = identity(51);
        let bob_identity = identity(52);
        let alice_store =
            MobileCounterStore::new(directory.path().join("mid-alice").display().to_string())
                .unwrap();
        let bob_store =
            MobileCounterStore::new(directory.path().join("mid-bob").display().to_string())
                .unwrap();
        let alice = MobileMeshSession::start(alice_identity.clone(), alice_store)
            .await
            .unwrap();
        let bob = MobileMeshSession::start(bob_identity.clone(), bob_store)
            .await
            .unwrap();
        let bob_address = address(&bob_identity);
        alice
            .register_peers(vec![stationary(bob_address.clone())])
            .await
            .unwrap();
        bob.register_peers(vec![stationary(address(&alice_identity))])
            .await
            .unwrap();

        // Warmup: one acknowledged message opens the fragment pipeline, so a
        // later multi-fragment commit enqueues every fragment into the MAC.
        let warmup = alice
            .compose_text(bob_address.clone(), 1, "warmup".to_owned())
            .await
            .unwrap();
        alice.commit_chat_batch(warmup.batch_id).await.unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let alice_update = alice.poll_update();
            let alice_chat = chat_effects(&alice);
            for frame in alice_update.outbound_frames {
                alice.complete_outbound_frame(frame.id, true).unwrap();
                bob.receive(MobileMeshRxRecord {
                    data: frame.data,
                    rssi_dbm: Some(-50),
                    lqi: None,
                    snr_cb: Some(80),
                    was_buffered: false,
                    was_acknowledged: false,
                    age_seconds: 0,
                    rx_end_ms: Some(0),
                })
                .unwrap();
            }
            let acked = alice_chat
                .deliveries
                .iter()
                .any(|delivery| delivery.state == MobileChatDeliveryState::Acknowledged);
            let bob_update = bob.poll_update();
            for frame in bob_update.outbound_frames.iter().cloned() {
                bob.complete_outbound_frame(frame.id, true).unwrap();
                alice
                    .receive(MobileMeshRxRecord {
                        data: frame.data,
                        rssi_dbm: Some(-50),
                        lqi: None,
                        snr_cb: Some(80),
                        was_buffered: false,
                        was_acknowledged: false,
                        age_seconds: 0,
                        rx_end_ms: Some(0),
                    })
                    .unwrap();
            }
            if acked {
                break;
            }
            assert!(Instant::now() < deadline, "warmup exchange never acked");
            std::thread::sleep(Duration::from_millis(5));
        }

        // Fragmented message: all fragments enter the MAC queue; the drain
        // blocks on the first fragment's physical completion.
        let body = "storm test payload ".repeat(24);
        let batch = alice
            .compose_text(bob_address, 2, body.clone())
            .await
            .unwrap();
        assert!(batch.mutations[0].fragment_count.unwrap_or(1) > 1);
        alice.commit_chat_batch(batch.batch_id).await.unwrap();

        // Wait for the first fragment to reach the platform (the worker is
        // now blocked awaiting its completion), then declare link failure
        // without completing it.
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let update = alice.poll_update();
            if !update.outbound_frames.is_empty() {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "first fragment never reached the platform"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        let fail_at = Instant::now();
        alice.fail_outbound_transmissions().unwrap();

        // The queued fragments behind the blocked one must not surface as
        // new platform transmissions, and every fragment must fail promptly
        // (the failure report must not wait out MAC listen/ack windows).
        let mut saw_failed = false;
        let quiet_deadline = fail_at + Duration::from_millis(1_000);
        while Instant::now() < quiet_deadline {
            let update = alice.poll_update();
            let chat = chat_effects(&alice);
            assert!(
                update.outbound_frames.is_empty(),
                "fragments queued behind a failed batch were still dispatched"
            );
            // The blocked fragment never left the radio, so it is
            // undelivered; one that aired and went unacknowledged failed.
            saw_failed |= chat.deliveries.iter().any(|delivery| {
                matches!(
                    delivery.state,
                    MobileChatDeliveryState::Failed | MobileChatDeliveryState::Undelivered
                )
            });
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(saw_failed, "batch failure never reported to the transcript");

        // Recovery: once the cancellation is processed, new sends flow again.
        let retry = alice
            .compose_text(address(&bob_identity), 3, "after failure".to_owned())
            .await
            .unwrap();
        alice.commit_chat_batch(retry.batch_id).await.unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let update = alice.poll_update();
            if !update.outbound_frames.is_empty() {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "transmissions never resumed after failure recovery"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// A group's region confines its messages: the multicast floods
    /// carrying the region the group was registered with, and a group
    /// registered again without one floods unconfined.
    #[tokio::test]
    async fn a_group_message_carries_the_group_region() {
        let directory = tempfile::tempdir().unwrap();
        let session = MobileMeshSession::start(
            identity(63),
            MobileCounterStore::new(directory.path().join("region").display().to_string()).unwrap(),
        )
        .await
        .unwrap();
        let key = vec![0x5Du8; 32];
        let conversation = crate::group_conversation_address(key.clone()).unwrap();

        let sent_region = |region: Option<Vec<u8>>, text: &'static str| {
            let session = &session;
            let key = key.clone();
            let conversation = conversation.clone();
            async move {
                session
                    .register_groups(vec![MobileGroupRegistrationRecord {
                        key,
                        max_flood_hops: None,
                        region_code: region,
                    }])
                    .await
                    .unwrap();
                let batch = session
                    .compose_text(conversation, 1, text.to_owned())
                    .await
                    .unwrap();
                session.commit_chat_batch(batch.batch_id).await.unwrap();
                let deadline = Instant::now() + Duration::from_secs(10);
                loop {
                    if let Some(frame) = session.poll_update().outbound_frames.into_iter().next() {
                        session.complete_outbound_frame(frame.id, true).unwrap();
                        let header = umsh_core::PacketHeader::parse(&frame.data).unwrap();
                        assert_eq!(header.packet_type(), umsh_core::PacketType::Multicast);
                        assert!(header.flood_hops.is_some(), "a group message floods");
                        let options = umsh_core::ParsedOptions::extract(
                            &frame.data,
                            header.options_range.clone(),
                        )
                        .unwrap();
                        return options.region;
                    }
                    assert!(Instant::now() < deadline, "group message never queued");
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            }
        };

        assert_eq!(
            sent_region(Some(vec![0x78, 0x53]), "regroup at the ridge").await,
            Some(umsh_core::RegionOption::List(umsh_core::RegionList::one([
                0x78, 0x53
            ])))
        );
        assert_eq!(sent_region(None, "anywhere at all").await, None);
        assert_eq!(
            session
                .register_groups(vec![MobileGroupRegistrationRecord {
                    key: key.clone(),
                    max_flood_hops: None,
                    region_code: Some(vec![0x78]),
                }])
                .await,
            Err(MobileMeshError::InvalidRequest)
        );
    }

    /// A group message crosses two real sessions over a shared group key.
    ///
    /// Multicast has no acknowledgment, so the sender's terminal state is
    /// `Sent`; the receiver attributes the message to a claimed hint and,
    /// because group sends carry the full source, resolves that hint to a
    /// real address it can name.
    #[tokio::test]
    async fn a_group_chat_message_crosses_two_sessions() {
        let directory = tempfile::tempdir().unwrap();
        let alice_identity = identity(61);
        let bob_identity = identity(62);
        let alice = MobileMeshSession::start(
            alice_identity.clone(),
            MobileCounterStore::new(directory.path().join("ch-alice").display().to_string())
                .unwrap(),
        )
        .await
        .unwrap();
        let bob = MobileMeshSession::start(
            bob_identity.clone(),
            MobileCounterStore::new(directory.path().join("ch-bob").display().to_string()).unwrap(),
        )
        .await
        .unwrap();

        let key = vec![0x5Cu8; 32];
        let conversation = crate::group_conversation_address(key.clone()).unwrap();
        assert!(conversation.starts_with("ch:"));
        alice
            .register_groups(group_registrations(vec![key.clone()]))
            .await
            .unwrap();
        bob.register_groups(group_registrations(vec![key]))
            .await
            .unwrap();

        let batch = alice
            .compose_text(conversation.clone(), 1, "regroup at the ridge".to_owned())
            .await
            .unwrap();
        assert_eq!(batch.checkpoint.conversation_address, conversation);
        alice.commit_chat_batch(batch.batch_id).await.unwrap();

        let mut alice_states = Vec::new();
        let mut received: Option<MobileChatMutationRecord> = None;
        let mut resolution: Option<MobileChatSenderResolutionRecord> = None;
        // The sender's delivery state lands on a later protocol tick than the
        // receiver's transcript, so all three are waited for together.
        let deadline = Instant::now() + Duration::from_secs(10);
        while received.is_none()
            || resolution.is_none()
            || !alice_states.contains(&MobileChatDeliveryState::Sent)
        {
            let alice_update = alice.poll_update();
            let alice_chat = chat_effects(&alice);
            for frame in alice_update.outbound_frames {
                alice.complete_outbound_frame(frame.id, true).unwrap();
                bob.receive(MobileMeshRxRecord {
                    data: frame.data,
                    rssi_dbm: Some(-70),
                    lqi: None,
                    snr_cb: Some(60),
                    was_buffered: false,
                    was_acknowledged: false,
                    age_seconds: 0,
                    rx_end_ms: Some(0),
                })
                .unwrap();
            }
            alice_states.extend(alice_chat.deliveries.iter().map(|delivery| delivery.state));

            let bob_update = bob.poll_update();
            let bob_chat = chat_effects(&bob);
            for frame in bob_update.outbound_frames {
                bob.complete_outbound_frame(frame.id, true).unwrap();
            }
            if let Some(record) = bob_chat
                .mutations
                .iter()
                .find(|mutation| mutation.body.as_deref() == Some("regroup at the ridge"))
            {
                received = Some(record.clone());
            }
            if let Some(record) = bob_chat.sender_resolutions.first() {
                resolution = Some(record.clone());
            }
            assert!(
                Instant::now() < deadline,
                "group message incomplete (mutation: {}, resolution: {}, states: {alice_states:?})",
                received.is_some(),
                resolution.is_some()
            );
            std::thread::sleep(Duration::from_millis(5));
        }

        let received = received.unwrap();
        assert_eq!(
            received.conversation_address.as_deref(),
            Some(&conversation[..])
        );
        assert_eq!(received.direction, Some(MobileChatDirection::Inbound));
        // The hint is what the wire carried; the address is what the full
        // source let the facade resolve it to.
        assert_eq!(
            received.sender_hint.as_deref(),
            Some(&hint_of(&alice_identity)[..])
        );
        assert_eq!(
            received.sender_address.as_deref(),
            Some(&address(&alice_identity)[..])
        );
        let rx = received
            .rx
            .expect("a received frame carries radio metadata");
        assert_eq!(rx.rssi_dbm, Some(-70));
        assert_eq!(rx.snr_centibels, Some(60));
        // Heard directly off the air: the link from the sender is the one
        // and only hop.
        assert_eq!(rx.hop_count, Some(1));

        let resolution = resolution.unwrap();
        assert_eq!(resolution.conversation_address, conversation);
        assert_eq!(resolution.sender_hint, hint_of(&alice_identity));
        assert_eq!(resolution.sender_address, address(&alice_identity));

        // Nothing acknowledges a multicast, so `Sent` is where it ends.
        assert!(alice_states.contains(&MobileChatDeliveryState::Sent));
        assert!(!alice_states.contains(&MobileChatDeliveryState::Acknowledged));
    }

    /// `EMERGENCY` chat goes out readable, and unreadable copies are ignored.
    ///
    /// The two halves are one rule seen from both ends, so they are proven
    /// together: what leaves carries no encryption, and a frame that arrives
    /// encrypted is refused however well it authenticates. The refused frame
    /// here is byte-for-byte the payload the accepted one carries, sealed
    /// under the same group key by the same sender—encryption is the only
    /// difference between the message that is shown and the message that is
    /// not.
    #[tokio::test]
    async fn emergency_chat_is_sent_readable_and_encrypted_copies_are_refused() {
        use umsh_core::{MicSize, PacketBuilder, PacketHeader};
        use umsh_crypto::{
            CryptoEngine, PairwiseKeys,
            software::{SoftwareAes, SoftwareSha256},
        };

        let directory = tempfile::tempdir().unwrap();
        let alice_identity = identity(71);
        let alice = MobileMeshSession::start(
            alice_identity.clone(),
            MobileCounterStore::new(directory.path().join("sos-alice").display().to_string())
                .unwrap(),
        )
        .await
        .unwrap();
        let bob = MobileMeshSession::start(
            identity(72),
            MobileCounterStore::new(directory.path().join("sos-bob").display().to_string())
                .unwrap(),
        )
        .await
        .unwrap();

        let key = crate::inspect_group_name(WellKnownGroups::EMERGENCY_NAME.to_owned())
            .unwrap()
            .key;
        let conversation = crate::group_conversation_address(key.clone()).unwrap();
        alice
            .register_groups(group_registrations(vec![key.clone()]))
            .await
            .unwrap();
        bob.register_groups(group_registrations(vec![key.clone()]))
            .await
            .unwrap();

        let body = "tower down at mile 14";
        let batch = alice
            .compose_text(conversation.clone(), 1, body.to_owned())
            .await
            .unwrap();
        alice.commit_chat_batch(batch.batch_id).await.unwrap();

        // Collect what Alice puts on the air. A message this short is one
        // frame; anything else the session emits is not a multicast on this
        // group and is filtered out below.
        let engine = CryptoEngine::new(SoftwareAes, SoftwareSha256);
        let group_keys = engine.derive_group_keys(&crate::group_key_from_bytes(&key).unwrap());
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut frame = None;
        while frame.is_none() {
            for outbound in alice.poll_update().outbound_frames {
                alice.complete_outbound_frame(outbound.id, true).unwrap();
                let header = match PacketHeader::parse(&outbound.data) {
                    Ok(header) => header,
                    Err(_) => continue,
                };
                if header.group == Some(group_keys.group_hint)
                    && header.packet_type() == umsh_core::PacketType::Multicast
                {
                    frame = Some((outbound.data, header));
                }
            }
            assert!(Instant::now() < deadline, "no emergency frame was sent");
            std::thread::sleep(Duration::from_millis(5));
        }
        let (frame, header) = frame.unwrap();

        // Half one: it left in the clear.
        let sec_info = header.sec_info.expect("a multicast frame carries SECINFO");
        assert!(
            !sec_info.scf.encrypted(),
            "emergency chat must be readable by any node in range"
        );
        assert!(
            matches!(header.source, umsh_core::SourceAddrRef::FullKeyAt { .. }),
            "emergency chat must name its sender outright"
        );

        // Half two: the same payload, from the same sender, under the same
        // group key—encrypted. It authenticates perfectly and must still
        // be refused. An earlier frame counter keeps it ahead of the real
        // frame in the group's replay window, so the genuine copy that
        // follows is judged on its own merits.
        let payload = {
            let mut opened = frame.clone();
            let range = engine
                .open_packet(
                    &mut opened,
                    &header,
                    &PairwiseKeys {
                        k_enc: group_keys.k_enc,
                        k_mic: group_keys.k_mic,
                    },
                    None,
                )
                .unwrap();
            opened[range].to_vec()
        };
        assert!(
            sec_info.frame_counter > 0,
            "the forged copy needs a lower counter than the genuine one"
        );
        let alice_key = decode_peer(&address(&alice_identity)).unwrap();
        let mut buf = [0u8; 256];
        let mut forged = PacketBuilder::new(&mut buf)
            .multicast(group_keys.group_hint)
            .source_full(&alice_key)
            .frame_counter(sec_info.frame_counter - 1)
            .encrypted()
            .mic_size(MicSize::Mic16)
            .payload(&payload)
            .build()
            .unwrap();
        engine
            .seal_packet(
                &mut forged,
                &PairwiseKeys {
                    k_enc: group_keys.k_enc,
                    k_mic: group_keys.k_mic,
                },
            )
            .unwrap();
        bob.receive(MobileMeshRxRecord {
            data: forged.as_bytes().to_vec(),
            rssi_dbm: Some(-70),
            lqi: None,
            snr_cb: Some(60),
            was_buffered: false,
            was_acknowledged: false,
            age_seconds: 0,
            rx_end_ms: Some(0),
        })
        .unwrap();

        crate::logging::capture::install();
        let mut refusal = None;
        let deadline = Instant::now() + Duration::from_secs(10);
        while refusal.is_none() {
            bob.poll_update();
            let chat = chat_effects(&bob);
            assert!(
                !chat
                    .mutations
                    .iter()
                    .any(|mutation| mutation.body.as_deref() == Some(body)),
                "an encrypted emergency frame reached the transcript"
            );
            refusal = crate::logging::capture::containing("dropped")
                .into_iter()
                .map(|record| record.message)
                .find(|line| line.contains("emergency-group"));
            assert!(
                Instant::now() < deadline,
                "the encrypted copy was not refused"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(refusal.unwrap().contains("encrypted"));

        // And the genuine one, differing only in that it is readable, lands.
        bob.receive(MobileMeshRxRecord {
            data: frame,
            rssi_dbm: Some(-70),
            lqi: None,
            snr_cb: Some(60),
            was_buffered: false,
            was_acknowledged: false,
            age_seconds: 0,
            rx_end_ms: Some(0),
        })
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut received = false;
        while !received {
            bob.poll_update();
            let chat = chat_effects(&bob);
            received = chat
                .mutations
                .iter()
                .any(|mutation| mutation.body.as_deref() == Some(body));
            assert!(Instant::now() < deadline, "the readable copy never arrived");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// A peer that opens a session with forward secrecy to this phone is
    /// answered from a fresh address, and the radio admits only the
    /// addresses it is told about: the session reports that address's hint
    /// while it lasts, and an empty set once the peer ends it.
    #[tokio::test]
    async fn an_accepted_forward_secret_session_reports_its_address() {
        use umsh_core::{MicSize, PacketBuilder, PacketHeader, PayloadType};
        use umsh_crypto::{
            CryptoEngine, PairwiseKeys,
            software::{SoftwareAes, SoftwareSha256},
        };
        use umsh_node::{MacCommand, mac_command};

        let directory = tempfile::tempdir().unwrap();
        let alice_identity = identity(75);
        let alice = MobileMeshSession::start(
            alice_identity.clone(),
            MobileCounterStore::new(directory.path().join("pfs-alice").display().to_string())
                .unwrap(),
        )
        .await
        .unwrap();
        let alice_key = decode_peer(&address(&alice_identity)).unwrap();
        let carol_key = *SoftwareIdentity::from_secret_bytes(&[76; 32]).public_key();
        let carol_ephemeral = *SoftwareIdentity::from_secret_bytes(&[77; 32]).public_key();
        // Pairwise keys are symmetric, so Alice's export is also Carol's.
        let entry = alice
            .host_peer_key_entries(vec![encode_peer_address(&carol_key)])
            .await
            .unwrap()
            .remove(0);
        let pairwise = PairwiseKeys {
            k_enc: entry.k_enc.try_into().unwrap(),
            k_mic: entry.k_mic.try_into().unwrap(),
        };
        let engine = CryptoEngine::new(SoftwareAes, SoftwareSha256);
        // A session request is answered only from a contact, which the app
        // makes one by registering it.
        alice
            .register_peers(vec![stationary(encode_peer_address(&carol_key))])
            .await
            .unwrap();
        let from_carol = |counter: u32, command: &MacCommand<'_>| {
            let mut body = [0u8; 80];
            let length = mac_command::encode(command, &mut body).unwrap();
            let mut payload = vec![PayloadType::MacCommand as u8];
            payload.extend_from_slice(&body[..length]);
            let mut buf = [0u8; 256];
            let mut frame = PacketBuilder::new(&mut buf)
                .unicast(alice_key.hint())
                .source_full(&carol_key)
                .frame_counter(counter)
                .encrypted()
                .mic_size(MicSize::Mic16)
                .payload(&payload)
                .build()
                .unwrap();
            engine.seal_packet(&mut frame, &pairwise).unwrap();
            MobileMeshRxRecord {
                data: frame.as_bytes().to_vec(),
                rssi_dbm: Some(-70),
                lqi: None,
                snr_cb: Some(60),
                was_buffered: false,
                was_acknowledged: false,
                age_seconds: 0,
                rx_end_ms: Some(0),
            }
        };

        alice
            .receive(from_carol(
                1,
                &MacCommand::PfsSessionRequest {
                    ephemeral_key: carol_ephemeral,
                    duration_minutes: 60,
                },
            ))
            .unwrap();
        let mut answered_from = None;
        let mut hints = None;
        let deadline = Instant::now() + Duration::from_secs(10);
        while answered_from.is_none() || hints.is_none() {
            let update = alice.poll_update();
            for outbound in update.outbound_frames {
                alice.complete_outbound_frame(outbound.id, true).unwrap();
                let mut data = outbound.data;
                let Ok(header) = PacketHeader::parse(&data) else {
                    continue;
                };
                let Ok(range) = engine.open_packet(&mut data, &header, &pairwise, None) else {
                    continue;
                };
                let body = &data[range];
                if body.first() == Some(&(PayloadType::MacCommand as u8))
                    && let Ok(MacCommand::PfsSessionResponse { ephemeral_key, .. }) =
                        mac_command::parse(&body[1..])
                {
                    answered_from = Some(ephemeral_key);
                }
            }
            if update.local_destination_hints.is_some() {
                hints = update.local_destination_hints;
            }
            assert!(Instant::now() < deadline, "the session was not answered");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            hints.unwrap(),
            vec![answered_from.unwrap().hint().0.to_vec()]
        );

        alice
            .receive(from_carol(2, &MacCommand::EndPfsSession))
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let update = alice.poll_update();
            for outbound in update.outbound_frames {
                alice.complete_outbound_frame(outbound.id, true).unwrap();
            }
            if let Some(hints) = update.local_destination_hints {
                assert!(hints.is_empty());
                break;
            }
            assert!(
                Instant::now() < deadline,
                "the ended session was not reported"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// A peer with Automatic PFS on is reported as one whose next message
    /// goes under a session with forward secrecy, with none held. Starting
    /// a session reports it starting, asked for here; ending the request
    /// reports none, and no session ended.
    #[tokio::test]
    async fn automatic_pfs_and_a_started_session_are_reported() {
        let directory = tempfile::tempdir().unwrap();
        let alice_identity = identity(86);
        let alice = MobileMeshSession::start(
            alice_identity,
            MobileCounterStore::new(directory.path().join("pfs-page").display().to_string())
                .unwrap(),
        )
        .await
        .unwrap();
        let carol_key = *SoftwareIdentity::from_secret_bytes(&[87; 32]).public_key();
        let carol = encode_peer_address(&carol_key);
        alice
            .register_peers(vec![stationary(carol.clone())])
            .await
            .unwrap();
        // The latest of each report, and how many frames went, across
        // polls; each frame is completed as the radio would.
        let mut conversations = None;
        let mut sessions = None;
        let mut sent = 0;
        type Want<'a> =
            &'a dyn Fn(&Option<Vec<String>>, &Option<Vec<MobilePfsSessionRecord>>, usize) -> bool;
        let mut reported = |want: Want<'_>, what: &str| {
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                let update = alice.poll_update();
                for outbound in &update.outbound_frames {
                    alice.complete_outbound_frame(outbound.id, true).unwrap();
                    sent += 1;
                }
                if update.forward_secret_conversations.is_some() {
                    conversations = update.forward_secret_conversations;
                }
                if update.pfs_sessions.is_some() {
                    sessions = update.pfs_sessions;
                }
                if want(&conversations, &sessions, sent) {
                    return (conversations.clone(), sessions.clone());
                }
                assert!(Instant::now() < deadline, "{what} was not reported");
                std::thread::sleep(Duration::from_millis(5));
            }
        };

        alice
            .set_automatic_secrecy(std::slice::from_ref(&carol))
            .await
            .unwrap();
        let (conversations, sessions) = reported(
            &|conversations, _, _| conversations.is_some(),
            "Automatic PFS",
        );
        assert_eq!(conversations, Some(vec![carol.clone()]));
        assert_eq!(sessions, Some(Vec::new()));

        alice.start_secrecy(&carol).await.unwrap();
        // The request goes before anything is ended.
        let (_, sessions) = reported(
            &|_, sessions, sent| sent > 0 && sessions.as_ref().is_some_and(|s| !s.is_empty()),
            "the request",
        );
        let session = &sessions.unwrap()[0];
        assert_eq!(session.address, carol);
        assert_eq!(session.phase, MobilePfsPhase::Starting);
        assert!(session.started_here);
        assert_eq!(session.last, None);

        alice.end_secrecy(&carol).await.unwrap();
        let (conversations, _) = reported(
            &|_, sessions, _| sessions.as_ref().is_some_and(Vec::is_empty),
            "the end",
        );
        assert_eq!(
            conversations,
            Some(vec![carol.clone()]),
            "Automatic PFS stays on"
        );

        alice.set_automatic_secrecy(&[]).await.unwrap();
        reported(
            &|conversations, _, _| conversations.as_ref().is_some_and(Vec::is_empty),
            "Automatic PFS off",
        );
    }

    /// While a session with forward secrecy is held with a peer, their
    /// conversation is reported as one whose next message goes under it,
    /// and a message composed then says so and goes under it. One composed
    /// for a session that ends before it leaves asks for another and waits
    /// for it rather than going without; and with none held, a message
    /// goes without one.
    #[tokio::test]
    async fn a_message_composed_under_a_held_session_goes_under_it_or_not_at_all() {
        use umsh_core::{MicSize, PacketBuilder, PacketHeader, PayloadType};
        use umsh_crypto::{
            CryptoEngine, PairwiseKeys,
            software::{SoftwareAes, SoftwareSha256},
        };
        use umsh_node::{MacCommand, mac_command};

        let directory = tempfile::tempdir().unwrap();
        let alice_identity = identity(82);
        let alice = MobileMeshSession::start(
            alice_identity.clone(),
            MobileCounterStore::new(directory.path().join("pfs-sends").display().to_string())
                .unwrap(),
        )
        .await
        .unwrap();
        let alice_key = decode_peer(&address(&alice_identity)).unwrap();
        let carol_key = *SoftwareIdentity::from_secret_bytes(&[83; 32]).public_key();
        let carol_session = SoftwareIdentity::from_secret_bytes(&[84; 32]);
        let carol = encode_peer_address(&carol_key);
        let entry = alice
            .host_peer_key_entries(vec![carol.clone()])
            .await
            .unwrap()
            .remove(0);
        let long_term = PairwiseKeys {
            k_enc: entry.k_enc.try_into().unwrap(),
            k_mic: entry.k_mic.try_into().unwrap(),
        };
        let engine = CryptoEngine::new(SoftwareAes, SoftwareSha256);
        alice
            .register_peers(vec![stationary(carol.clone())])
            .await
            .unwrap();
        let heard = |data: &[u8]| MobileMeshRxRecord {
            data: data.to_vec(),
            rssi_dbm: Some(-70),
            lqi: None,
            snr_cb: Some(60),
            was_buffered: false,
            was_acknowledged: false,
            age_seconds: 0,
            rx_end_ms: Some(0),
        };
        let from_carol = |counter: u32, command: &MacCommand<'_>| {
            let mut body = [0u8; 80];
            let length = mac_command::encode(command, &mut body).unwrap();
            let mut payload = vec![PayloadType::MacCommand as u8];
            payload.extend_from_slice(&body[..length]);
            let mut buf = [0u8; 256];
            let mut frame = PacketBuilder::new(&mut buf)
                .unicast(alice_key.hint())
                .source_full(&carol_key)
                .frame_counter(counter)
                .encrypted()
                .mic_size(MicSize::Mic16)
                .payload(&payload)
                .build()
                .unwrap();
            engine.seal_packet(&mut frame, &long_term).unwrap();
            heard(frame.as_bytes())
        };
        // What a frame of Alice's carries, when `keys` open it.
        let opened = |data: &[u8], keys: &PairwiseKeys| {
            let mut data = data.to_vec();
            let header = PacketHeader::parse(&data).ok()?;
            let range = engine.open_packet(&mut data, &header, keys, None).ok()?;
            Some(data[range].to_vec())
        };
        let is_text = |body: &[u8]| body.first() == Some(&(PayloadType::TextMessage as u8));
        let poll = || {
            let update = alice.poll_update();
            for outbound in &update.outbound_frames {
                alice.complete_outbound_frame(outbound.id, true).unwrap();
            }
            update
        };
        let reported = |expected: Vec<String>| {
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                if poll().forward_secret_conversations.as_ref() == Some(&expected) {
                    return;
                }
                assert!(Instant::now() < deadline, "never reported {expected:?}");
                std::thread::sleep(Duration::from_millis(5));
            }
        };

        // Carol opens a session, and confirms it with a frame under it.
        alice
            .receive(from_carol(
                1,
                &MacCommand::PfsSessionRequest {
                    ephemeral_key: *carol_session.public_key(),
                    duration_minutes: 60,
                },
            ))
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let alice_session = 'answered: loop {
            for outbound in poll().outbound_frames {
                if let Some(body) = opened(&outbound.data, &long_term)
                    && body.first() == Some(&(PayloadType::MacCommand as u8))
                    && let Ok(MacCommand::PfsSessionResponse { ephemeral_key, .. }) =
                        mac_command::parse(&body[1..])
                {
                    break 'answered ephemeral_key;
                }
            }
            assert!(Instant::now() < deadline, "the session was not answered");
            std::thread::sleep(Duration::from_millis(5));
        };
        let session_keys = engine.derive_pairwise_keys(
            &carol_session.shared_secret_with(&alice_session).unwrap(),
            carol_session.public_key(),
            &alice_session,
        );
        let mut buf = [0u8; 256];
        let mut frame = PacketBuilder::new(&mut buf)
            .unicast(alice_session.hint())
            .source_full(carol_session.public_key())
            .frame_counter(1)
            .encrypted()
            .mic_size(MicSize::Mic4)
            .payload(&[PayloadType::TextMessage as u8, 0])
            .build()
            .unwrap();
        engine.seal_packet(&mut frame, &session_keys).unwrap();
        alice.receive(heard(frame.as_bytes())).unwrap();
        reported(vec![carol.clone()]);

        // Composed now, a message goes under the session, and never without
        // it.
        let batch = alice
            .compose_typed(carol.clone(), 1, "under the session".to_owned(), None)
            .await
            .unwrap();
        assert_eq!(batch.mutations[0].forward_secret, Some(true));
        alice.commit_chat_batch(batch.batch_id).await.unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        'sent: loop {
            for outbound in poll().outbound_frames {
                assert!(
                    !opened(&outbound.data, &long_term).is_some_and(|body| is_text(&body)),
                    "the message went without the session"
                );
                if opened(&outbound.data, &session_keys).is_some_and(|body| is_text(&body)) {
                    break 'sent;
                }
            }
            assert!(Instant::now() < deadline, "the message never went");
            std::thread::sleep(Duration::from_millis(5));
        }

        // Carol ends the session. A message composed for it that finds it
        // over by the time it leaves asks Carol for another and waits for
        // it, showing the request go, rather than going without one. (The
        // first message, if still unacknowledged, asks the same.)
        let batch = alice
            .compose_typed(carol.clone(), 2, "meant for the session".to_owned(), None)
            .await
            .unwrap();
        assert_eq!(batch.mutations[0].forward_secret, Some(true));
        let handle = batch.mutations[0].handle;
        alice
            .receive(from_carol(2, &MacCommand::EndPfsSession))
            .unwrap();
        let (mut committed, mut asked, mut sent) = (false, false, false);
        let deadline = Instant::now() + Duration::from_secs(10);
        while !(asked && sent) {
            let update = poll();
            let chat = chat_effects(&alice);
            if !committed && update.forward_secret_conversations == Some(Vec::new()) {
                alice.commit_chat_batch(batch.batch_id).await.unwrap();
                committed = true;
            }
            for outbound in &update.outbound_frames {
                let body = opened(&outbound.data, &long_term);
                assert!(
                    !body.as_ref().is_some_and(|body| is_text(body)),
                    "the message went without the session"
                );
                asked |= body.is_some_and(|body| {
                    body.first() == Some(&(PayloadType::MacCommand as u8))
                        && matches!(
                            mac_command::parse(&body[1..]),
                            Ok(MacCommand::PfsSessionRequest { .. })
                        )
                });
            }
            for delivery in chat.deliveries.iter().filter(|d| d.handle == handle) {
                assert_ne!(delivery.state, MobileChatDeliveryState::Undelivered);
                sent |= delivery.state == MobileChatDeliveryState::Sent;
            }
            assert!(Instant::now() < deadline, "no session was asked for");
            std::thread::sleep(Duration::from_millis(5));
        }

        // With none held, a message goes without one.
        let batch = alice
            .compose_typed(carol.clone(), 3, "in the open".to_owned(), None)
            .await
            .unwrap();
        assert_eq!(batch.mutations[0].forward_secret, Some(false));
    }

    /// A phone that composed a message to Carol whose radio link failed
    /// under it: the session, Carol's address and long-term keys, the
    /// message as the platform names it, and its archived frames.
    async fn undelivered_to_carol(
        seed: u8,
        directory: &std::path::Path,
    ) -> (
        Arc<MobileMeshSession>,
        String,
        umsh_crypto::PairwiseKeys,
        MobileChatOriginalRef,
        Vec<MobileChatArchiveRecord>,
    ) {
        let alice = MobileMeshSession::start(
            identity(seed),
            MobileCounterStore::new(directory.join("resend").display().to_string()).unwrap(),
        )
        .await
        .unwrap();
        let carol_key = *SoftwareIdentity::from_secret_bytes(&[seed + 1; 32]).public_key();
        let carol = encode_peer_address(&carol_key);
        let entry = alice
            .host_peer_key_entries(vec![carol.clone()])
            .await
            .unwrap()
            .remove(0);
        let long_term = umsh_crypto::PairwiseKeys {
            k_enc: entry.k_enc.try_into().unwrap(),
            k_mic: entry.k_mic.try_into().unwrap(),
        };
        alice
            .register_peers(vec![stationary(carol.clone())])
            .await
            .unwrap();
        let batch = alice
            .compose_text(carol.clone(), 1, "meet at the ridge".to_owned())
            .await
            .unwrap();
        let mutation = &batch.mutations[0];
        let original = MobileChatOriginalRef {
            session_id: mutation.session_id,
            handle: mutation.handle,
            wire_id: mutation.wire_id,
            epoch: mutation.epoch,
        };
        alice.commit_chat_batch(batch.batch_id).await.unwrap();
        alice.fail_outbound_transmissions().unwrap();
        let handle = original.handle;
        // Unconfirmed, or undelivered if it never left for the radio.
        poll_until(&alice, "the message never failed", |_, chat| {
            chat.deliveries.iter().any(|delivery| {
                delivery.handle == handle
                    && matches!(
                        delivery.state,
                        MobileChatDeliveryState::Failed | MobileChatDeliveryState::Undelivered
                    )
            })
        });
        (alice, carol, long_term, original, batch.archives)
    }

    /// Polls `alice` until `done` holds of an update and the chat effects
    /// with it, airing what goes out.
    fn poll_until(
        alice: &MobileMeshSession,
        what: &str,
        mut done: impl FnMut(&MobileMeshSessionUpdateRecord, &ChatBatchEffects) -> bool,
    ) {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let update = alice.poll_update();
            for outbound in &update.outbound_frames {
                // One the link failure already retired has nothing to
                // complete.
                let _ = alice.complete_outbound_frame(outbound.id, true);
            }
            if done(&update, &chat_effects(alice)) {
                return;
            }
            assert!(Instant::now() < deadline, "{what}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// What a frame of Alice's carries under `keys`, after its payload type.
    fn opened_with(data: &[u8], keys: &umsh_crypto::PairwiseKeys) -> Option<(u8, Vec<u8>)> {
        use umsh_crypto::{
            CryptoEngine,
            software::{SoftwareAes, SoftwareSha256},
        };
        let engine = CryptoEngine::new(SoftwareAes, SoftwareSha256);
        let mut data = data.to_vec();
        let header = umsh_core::PacketHeader::parse(&data).ok()?;
        let range = engine.open_packet(&mut data, &header, keys, None).ok()?;
        let body = &data[range];
        Some((*body.first()?, body[1..].to_vec()))
    }

    /// A text frame's message ID and what it edits, if it edits anything.
    fn text_of((kind, body): &(u8, Vec<u8>)) -> Option<(u8, Option<u8>)> {
        (*kind == umsh_core::PayloadType::TextMessage as u8).then(|| {
            let message = umsh_text::codec::parse(body).unwrap();
            (message.sequence.unwrap().message_id, message.editing)
        })
    }

    /// A message that was not delivered goes again as itself: under its
    /// own wire ID, never as an edit, with word of it to come where the
    /// platform is told first.
    #[tokio::test]
    async fn a_message_not_delivered_goes_again_as_itself() {
        let directory = tempfile::tempdir().unwrap();
        let (alice, carol, long_term, original, archives) =
            undelivered_to_carol(85, directory.path()).await;
        let handle = original.handle;

        alice
            .resend_chat(carol, original.clone(), archives, false)
            .await
            .unwrap();
        let mut told = false;
        let mut resent = None;
        poll_until(&alice, "the message never went again", |update, chat| {
            if let Some(record) = chat.resends.first() {
                assert_eq!(record.message, original);
                assert_eq!(record.delivery_handle, handle, "this session's handle");
                assert!(!record.forward_secret);
                told = true;
            }
            assert!(
                told || !chat.deliveries.iter().any(|d| d.handle == handle),
                "word of it came before the platform was told"
            );
            for outbound in &update.outbound_frames {
                if let Some(sent) = opened_with(&outbound.data, &long_term)
                    .as_ref()
                    .and_then(text_of)
                {
                    resent = Some(sent);
                }
            }
            told && resent.is_some()
        });
        assert_eq!(
            resent,
            Some((original.wire_id.unwrap(), None)),
            "itself, not an edit"
        );
    }

    /// Sent again under forward secrecy with none held, a message asks for
    /// a session and waits for it, reading as sent once the request has
    /// gone; nothing of it goes without one.
    #[tokio::test]
    async fn a_message_sent_again_under_forward_secrecy_asks_for_a_session() {
        use umsh_node::{MacCommand, mac_command};

        let directory = tempfile::tempdir().unwrap();
        let (alice, carol, long_term, original, archives) =
            undelivered_to_carol(87, directory.path()).await;
        let handle = original.handle;

        alice
            .resend_chat(carol, original, archives, true)
            .await
            .unwrap();
        let mut asked = false;
        let mut sent = false;
        poll_until(&alice, "no session was asked for", |update, chat| {
            for record in &chat.resends {
                assert!(record.forward_secret);
            }
            for outbound in &update.outbound_frames {
                let body = opened_with(&outbound.data, &long_term);
                assert!(
                    body.as_ref().and_then(text_of).is_none(),
                    "it went without a session"
                );
                asked |= body.is_some_and(|(kind, body)| {
                    kind == umsh_core::PayloadType::MacCommand as u8
                        && matches!(
                            mac_command::parse(&body),
                            Ok(MacCommand::PfsSessionRequest { .. })
                        )
                });
            }
            sent |= chat.deliveries.iter().any(|delivery| {
                delivery.handle == handle && delivery.state == MobileChatDeliveryState::Sent
            });
            asked && sent
        });
    }

    /// A session with forward secrecy that a previous run held is listened
    /// for from the start, and a peer still using it is told it is over.
    #[tokio::test]
    async fn a_session_lost_to_a_restart_is_ended_with_its_peer() {
        use umsh_core::{PacketBuilder, PacketHeader, PayloadType};
        use umsh_crypto::{
            CryptoEngine, PairwiseKeys,
            software::{SoftwareAes, SoftwareSha256},
        };
        use umsh_node::{MacCommand, PfsSessionRecord, mac_command};

        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("pfs-restart").display().to_string();
        let alice_identity = identity(78);
        let alice_key = decode_peer(&address(&alice_identity)).unwrap();
        let carol_key = *SoftwareIdentity::from_secret_bytes(&[79; 32]).public_key();
        let record = PfsSessionRecord {
            peer: carol_key,
            local_ephemeral: *SoftwareIdentity::from_secret_bytes(&[80; 32]).public_key(),
            peer_ephemeral: *SoftwareIdentity::from_secret_bytes(&[81; 32]).public_key(),
            expires_at: None,
            lifetime_s: 3_600,
        };
        let store = MobileCounterStore::new(root.clone()).unwrap();
        store
            .keep_forward_secrecy_records(&alice_key, &PfsSessionRecord::encode_all(&[record]))
            .unwrap();

        let alice = MobileMeshSession::start(alice_identity.clone(), store.clone())
            .await
            .unwrap();
        let entry = alice
            .host_peer_key_entries(vec![encode_peer_address(&carol_key)])
            .await
            .unwrap()
            .remove(0);
        let pairwise = PairwiseKeys {
            k_enc: entry.k_enc.try_into().unwrap(),
            k_mic: entry.k_mic.try_into().unwrap(),
        };

        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(hints) = alice.poll_update().local_destination_hints {
                assert_eq!(hints, vec![record.local_ephemeral.hint().0.to_vec()]);
                break;
            }
            assert!(
                Instant::now() < deadline,
                "the retired address was not reported"
            );
            std::thread::sleep(Duration::from_millis(5));
        }

        // Carol, still holding the session, says something under it. The
        // keys are hers alone now, so what she sealed it with does not
        // matter.
        let mut buf = [0u8; 256];
        let frame = PacketBuilder::new(&mut buf)
            .unicast(record.local_ephemeral.hint())
            .source_full(&record.peer_ephemeral)
            .frame_counter(9)
            .encrypted()
            .payload(&[PayloadType::TextMessage as u8, 0])
            .build()
            .unwrap();
        alice
            .receive(MobileMeshRxRecord {
                data: frame.as_bytes().to_vec(),
                rssi_dbm: Some(-70),
                lqi: None,
                snr_cb: Some(60),
                was_buffered: false,
                was_acknowledged: false,
                age_seconds: 0,
                rx_end_ms: Some(0),
            })
            .unwrap();

        let engine = CryptoEngine::new(SoftwareAes, SoftwareSha256);
        let deadline = Instant::now() + Duration::from_secs(10);
        'ended: loop {
            for outbound in alice.poll_update().outbound_frames {
                alice.complete_outbound_frame(outbound.id, true).unwrap();
                let mut data = outbound.data;
                let Ok(header) = PacketHeader::parse(&data) else {
                    continue;
                };
                let Ok(range) = engine.open_packet(&mut data, &header, &pairwise, None) else {
                    continue;
                };
                let body = &data[range];
                if body.first() == Some(&(PayloadType::MacCommand as u8))
                    && mac_command::parse(&body[1..]) == Ok(MacCommand::EndPfsSession)
                {
                    assert_eq!(header.dst, Some(carol_key.hint()));
                    break 'ended;
                }
            }
            assert!(Instant::now() < deadline, "the session was not ended");
            std::thread::sleep(Duration::from_millis(5));
        }
        // Until Carol acknowledges, the record stays.
        assert_eq!(
            PfsSessionRecord::decode_all(&store.load_forward_secrecy_records(&alice_key).unwrap())
                .len(),
            1
        );
    }

    /// `public` chat is shown only with its sender's full key.
    ///
    /// The group key is public knowledge, so membership proves nothing
    /// about who wrote a message; the full key is what lets the reader check.
    /// The refused frame is the payload the accepted one carries, sealed under
    /// the same key by the same sender, naming them only by hint.
    #[tokio::test]
    async fn public_chat_without_the_full_source_key_is_refused() {
        use umsh_core::{MicSize, NodeHint, PacketBuilder, PacketHeader};
        use umsh_crypto::{
            CryptoEngine, PairwiseKeys,
            software::{SoftwareAes, SoftwareSha256},
        };

        let directory = tempfile::tempdir().unwrap();
        let alice_identity = identity(73);
        let alice = MobileMeshSession::start(
            alice_identity.clone(),
            MobileCounterStore::new(directory.path().join("pub-alice").display().to_string())
                .unwrap(),
        )
        .await
        .unwrap();
        let bob = MobileMeshSession::start(
            identity(74),
            MobileCounterStore::new(directory.path().join("pub-bob").display().to_string())
                .unwrap(),
        )
        .await
        .unwrap();

        let key = crate::inspect_group_name(WellKnownGroups::PUBLIC_NAME.to_owned())
            .unwrap()
            .key;
        let conversation = crate::group_conversation_address(key.clone()).unwrap();
        alice
            .register_groups(group_registrations(vec![key.clone()]))
            .await
            .unwrap();
        bob.register_groups(group_registrations(vec![key.clone()]))
            .await
            .unwrap();

        let body = "anyone near the trailhead?";
        let batch = alice
            .compose_text(conversation.clone(), 1, body.to_owned())
            .await
            .unwrap();
        alice.commit_chat_batch(batch.batch_id).await.unwrap();

        let engine = CryptoEngine::new(SoftwareAes, SoftwareSha256);
        let group_keys = engine.derive_group_keys(&crate::group_key_from_bytes(&key).unwrap());
        let pairwise = PairwiseKeys {
            k_enc: group_keys.k_enc,
            k_mic: group_keys.k_mic,
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut frame = None;
        while frame.is_none() {
            for outbound in alice.poll_update().outbound_frames {
                alice.complete_outbound_frame(outbound.id, true).unwrap();
                let header = match PacketHeader::parse(&outbound.data) {
                    Ok(header) => header,
                    Err(_) => continue,
                };
                if header.group == Some(group_keys.group_hint)
                    && header.packet_type() == umsh_core::PacketType::Multicast
                {
                    frame = Some((outbound.data, header));
                }
            }
            assert!(Instant::now() < deadline, "no public frame was sent");
            std::thread::sleep(Duration::from_millis(5));
        }
        let (frame, header) = frame.unwrap();
        assert!(
            header.fcf.full_source(),
            "public chat must name its sender outright"
        );
        let sec_info = header.sec_info.expect("a multicast frame carries SECINFO");
        let payload = {
            let mut opened = frame.clone();
            let range = engine
                .open_packet(&mut opened, &header, &pairwise, None)
                .unwrap();
            opened[range].to_vec()
        };

        let alice_key = decode_peer(&address(&alice_identity)).unwrap();
        let hint = NodeHint([alice_key.0[0], alice_key.0[1], alice_key.0[2]]);
        let mut buf = [0u8; 256];
        let mut forged = PacketBuilder::new(&mut buf)
            .multicast(group_keys.group_hint)
            .source_hint(hint)
            .frame_counter(sec_info.frame_counter)
            .encrypted()
            .mic_size(MicSize::Mic16)
            .payload(&payload)
            .build()
            .unwrap();
        engine.seal_packet(&mut forged, &pairwise).unwrap();
        let rx = |data: Vec<u8>| MobileMeshRxRecord {
            data,
            rssi_dbm: Some(-70),
            lqi: None,
            snr_cb: Some(60),
            was_buffered: false,
            was_acknowledged: false,
            age_seconds: 0,
            rx_end_ms: Some(0),
        };
        bob.receive(rx(forged.as_bytes().to_vec())).unwrap();

        crate::logging::capture::install();
        let mut refusal = None;
        let deadline = Instant::now() + Duration::from_secs(10);
        while refusal.is_none() {
            bob.poll_update();
            let chat = chat_effects(&bob);
            assert!(
                !chat
                    .mutations
                    .iter()
                    .any(|mutation| mutation.body.as_deref() == Some(body)),
                "a hint-only public frame reached the transcript"
            );
            refusal = crate::logging::capture::containing("dropped")
                .into_iter()
                .map(|record| record.message)
                .find(|line| line.contains("Public-group"));
            assert!(
                Instant::now() < deadline,
                "the hint-only copy was not refused"
            );
            std::thread::sleep(Duration::from_millis(5));
        }

        bob.receive(rx(frame)).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut received = false;
        while !received {
            bob.poll_update();
            let chat = chat_effects(&bob);
            received = chat
                .mutations
                .iter()
                .any(|mutation| mutation.body.as_deref() == Some(body));
            assert!(Instant::now() < deadline, "the full-key copy never arrived");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Repair still works once emergency traffic stops being encrypted.
    ///
    /// A resend request goes out group-addressed and, on `EMERGENCY`, in
    /// the clear, so it is a frame the receiving gate now judges: were the
    /// two halves of the rule out of step, a dropped fragment there could
    /// never be recovered and a long emergency message would never assemble.
    ///
    /// It also covers group repair as such, which nothing else does: it is
    /// the only test where a member has to ask for a fragment and get it.
    /// Bob has not spoken on the group, so the gap waits for him to ask,
    /// which he does as soon as it may be asked for.
    /// Two separate faults used to stop that dead—the requester could not
    /// address a group member it had never registered as a peer, and the
    /// sender refused to serve any frame still sitting in `in_flight`, which
    /// a multicast never left. Either one alone leaves this failing.
    ///
    /// Runs on the real clock, and takes the repair grace period in real
    /// seconds because of it. Virtual time is faster but not usable here:
    /// the runtime leaps to the next deadline whenever it is idle, and a
    /// test that drives it from outside idles constantly, so under load the
    /// reassembly can age out its whole 90-second lifetime between two
    /// polls.
    #[tokio::test]
    async fn a_dropped_emergency_fragment_is_repaired() {
        let directory = tempfile::tempdir().unwrap();
        let alice = MobileMeshSession::start(
            identity(73),
            MobileCounterStore::new(directory.path().join("sos-frag-a").display().to_string())
                .unwrap(),
        )
        .await
        .unwrap();
        let bob = MobileMeshSession::start(
            identity(74),
            MobileCounterStore::new(directory.path().join("sos-frag-b").display().to_string())
                .unwrap(),
        )
        .await
        .unwrap();

        let key = crate::inspect_group_name(WellKnownGroups::EMERGENCY_NAME.to_owned())
            .unwrap()
            .key;
        let conversation = crate::group_conversation_address(key.clone()).unwrap();
        alice
            .register_groups(group_registrations(vec![key.clone()]))
            .await
            .unwrap();
        bob.register_groups(group_registrations(vec![key]))
            .await
            .unwrap();

        let body: String = (0..600)
            .map(|index| char::from(b'a' + (index % 26) as u8))
            .collect();
        let batch = alice
            .compose_text(conversation.clone(), 1, body.clone())
            .await
            .unwrap();
        assert!(batch.mutations[0].fragment_count.unwrap() > 1);
        // Alice's own archive, as the platform would keep it: the only thing
        // she can answer a resend request out of.
        let archives: std::collections::HashMap<(u8, Option<u8>), Vec<u8>> = batch
            .archives
            .iter()
            .map(|archive| {
                (
                    (archive.message_id, archive.fragment_index),
                    archive.payload.clone(),
                )
            })
            .collect();
        alice.commit_chat_batch(batch.batch_id).await.unwrap();

        let mut sent = 0;
        let mut repairs = 0;
        let mut assembled: Option<String> = None;
        let mut partial: Option<(u64, u32)> = None;
        let mut asked = false;
        let deadline = Instant::now() + Duration::from_secs(40);
        while assembled.as_deref() != Some(body.as_str()) {
            let alice_update = alice.poll_update();
            let alice_chat = chat_effects(&alice);
            for frame in alice_update.outbound_frames {
                alice.complete_outbound_frame(frame.id, true).unwrap();
                sent += 1;
                // The radio eats the second fragment. Everything after it
                // gets through, so only a repair can complete the message.
                if sent == 2 {
                    continue;
                }
                bob.receive(MobileMeshRxRecord {
                    data: frame.data,
                    rssi_dbm: Some(-70),
                    lqi: None,
                    snr_cb: Some(60),
                    was_buffered: false,
                    was_acknowledged: false,
                    age_seconds: 0,
                    rx_end_ms: Some(0),
                })
                .unwrap();
            }
            for lookup in &alice_chat.archive_lookups {
                match archives.get(&(lookup.message_id, lookup.fragment_index)) {
                    Some(payload) => alice
                        .apply_chat_archive_result(
                            lookup.request_id,
                            MobileChatArchiveResultKind::Found,
                            payload.clone(),
                        )
                        .unwrap(),
                    None => alice
                        .apply_chat_archive_result(
                            lookup.request_id,
                            MobileChatArchiveResultKind::Unknown,
                            Vec::new(),
                        )
                        .unwrap(),
                }
            }

            let bob_update = bob.poll_update();
            let bob_chat = chat_effects(&bob);
            for frame in bob_update.outbound_frames {
                bob.complete_outbound_frame(frame.id, true).unwrap();
                repairs += 1;
                alice
                    .receive(MobileMeshRxRecord {
                        data: frame.data,
                        rssi_dbm: Some(-70),
                        lqi: None,
                        snr_cb: Some(60),
                        was_buffered: false,
                        was_acknowledged: false,
                        age_seconds: 0,
                        rx_end_ms: Some(0),
                    })
                    .unwrap();
            }
            for mutation in &bob_chat.mutations {
                partial.get_or_insert((mutation.session_id, mutation.handle));
                if let Some(text) = mutation.body.as_deref() {
                    assembled = Some(text.to_owned());
                }
            }
            // Asking is refused until the stalled fragment is up for repair.
            if !asked && let Some((session_id, handle)) = partial {
                asked = bob.request_chat_repair(session_id, handle).await.unwrap();
            }
            assert!(
                Instant::now() < deadline,
                "a dropped emergency fragment was never repaired \
                 ({repairs} repair frame(s), assembled {:?})",
                assembled.as_ref().map(|text| text.len())
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(repairs > 0, "the message assembled without any repair");
    }

    /// A repeater's copy of our own group message is not a second message.
    ///
    /// Every multicast send carries our full source address so strangers can
    /// address repairs to us, which means a relayed copy comes back naming us
    /// as the sender. Feeding that to the transcript would show the user
    /// their own message twice—once as sent, once as received from
    /// themselves.
    #[tokio::test]
    async fn a_relayed_copy_of_our_own_group_message_is_not_transcribed() {
        let directory = tempfile::tempdir().unwrap();
        let identity = identity(67);
        let session = MobileMeshSession::start(
            identity.clone(),
            MobileCounterStore::new(directory.path().join("echo").display().to_string()).unwrap(),
        )
        .await
        .unwrap();

        let key = vec![0x3Eu8; 32];
        let conversation = crate::group_conversation_address(key.clone()).unwrap();
        session
            .register_groups(group_registrations(vec![key]))
            .await
            .unwrap();

        let batch = session
            .compose_text(conversation.clone(), 1, "anyone out there".to_owned())
            .await
            .unwrap();
        session.commit_chat_batch(batch.batch_id).await.unwrap();

        // Feed every frame the session emits straight back into it, which is
        // exactly what a repeater in range does.
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut echoed = 0;
        let mut inbound = Vec::new();
        while echoed == 0
            || Instant::now() < deadline.min(Instant::now() + Duration::from_millis(1))
        {
            let update = session.poll_update();
            let chat = chat_effects(&session);
            for frame in update.outbound_frames {
                session.complete_outbound_frame(frame.id, true).unwrap();
                session
                    .receive(MobileMeshRxRecord {
                        data: frame.data,
                        rssi_dbm: Some(-60),
                        lqi: None,
                        snr_cb: Some(70),
                        was_buffered: false,
                        was_acknowledged: false,
                        age_seconds: 0,
                        rx_end_ms: Some(0),
                    })
                    .unwrap();
                echoed += 1;
            }
            inbound.extend(
                chat.mutations
                    .iter()
                    .filter(|mutation| mutation.direction == Some(MobileChatDirection::Inbound))
                    .cloned(),
            );
            if echoed > 0 && Instant::now() > deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
            if echoed > 0 {
                // Give the echo every chance to be (wrongly) transcribed.
                for _ in 0..20 {
                    session.poll_update();
                    let chat = chat_effects(&session);
                    inbound.extend(
                        chat.mutations
                            .iter()
                            .filter(|mutation| {
                                mutation.direction == Some(MobileChatDirection::Inbound)
                            })
                            .cloned(),
                    );
                    std::thread::sleep(Duration::from_millis(5));
                }
                break;
            }
        }

        assert!(echoed > 0, "the session never transmitted the message");
        assert!(
            inbound.is_empty(),
            "our own relayed message was transcribed as inbound: {inbound:?}"
        );
    }

    /// A message addressed to our own key is a message, not an echo.
    ///
    /// The unicast goes out naming us as both sender and destination, so it
    /// arrives looking exactly like the relayed group copy above; only the
    /// packet family tells them apart. Nothing can carry it without a
    /// neighbor willing to repeat it, which is what the echo below stands in
    /// for.
    #[tokio::test]
    async fn a_message_addressed_to_ourselves_is_transcribed() {
        let directory = tempfile::tempdir().unwrap();
        let identity = identity(71);
        let session = MobileMeshSession::start(
            identity.clone(),
            MobileCounterStore::new(directory.path().join("self").display().to_string()).unwrap(),
        )
        .await
        .unwrap();

        let own_address = address(&identity);
        session
            .register_peers(vec![stationary(own_address.clone())])
            .await
            .unwrap();

        let body = "note to self".to_owned();
        let batch = session
            .compose_text(own_address, 7, body.clone())
            .await
            .unwrap();
        session.commit_chat_batch(batch.batch_id).await.unwrap();

        // Stand in for the repeater: every frame the session emits goes back
        // in, including the acknowledgment it composes for its own message.
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut inbound = Vec::new();
        while Instant::now() < deadline {
            let update = session.poll_update();
            let chat = chat_effects(&session);
            for frame in update.outbound_frames {
                session.complete_outbound_frame(frame.id, true).unwrap();
                session
                    .receive(MobileMeshRxRecord {
                        data: frame.data,
                        rssi_dbm: Some(-60),
                        lqi: None,
                        snr_cb: Some(70),
                        was_buffered: false,
                        was_acknowledged: false,
                        age_seconds: 0,
                        rx_end_ms: Some(0),
                    })
                    .unwrap();
            }
            inbound.extend(
                chat.mutations
                    .iter()
                    .filter(|mutation| mutation.direction == Some(MobileChatDirection::Inbound))
                    .cloned(),
            );
            if !inbound.is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }

        assert!(
            inbound
                .iter()
                .any(|mutation| mutation.body.as_deref() == Some(body.as_str())),
            "the message we sent ourselves never arrived: {inbound:?}"
        );
    }

    /// Composing needs a group this session actually holds: an address for
    /// an unregistered key, and an address for a group that was left, are
    /// both refused rather than silently sent nowhere.
    #[tokio::test]
    async fn composing_to_an_unheld_group_is_refused() {
        let directory = tempfile::tempdir().unwrap();
        let session = MobileMeshSession::start(
            identity(63),
            MobileCounterStore::new(directory.path().join("unheld").display().to_string()).unwrap(),
        )
        .await
        .unwrap();

        let key = vec![0x77u8; 32];
        let conversation = crate::group_conversation_address(key.clone()).unwrap();
        assert_eq!(
            session
                .compose_text(conversation.clone(), 1, "hello".to_owned())
                .await,
            Err(MobileMeshError::UnknownConversation)
        );

        session
            .register_groups(group_registrations(vec![key.clone()]))
            .await
            .unwrap();
        let batch = session
            .compose_text(conversation.clone(), 2, "hello".to_owned())
            .await
            .expect("a joined group composes");
        // Rejected rather than committed: this test is about which addresses
        // resolve, and an uncommitted batch would block the next compose.
        session
            .reject_chat_batch(batch.batch_id, Vec::new())
            .await
            .unwrap();

        session.remove_groups(vec![key]).await.unwrap();
        assert_eq!(
            session
                .compose_text(conversation, 3, "hello".to_owned())
                .await,
            Err(MobileMeshError::UnknownConversation)
        );
    }

    /// A malformed conversation address is rejected the same way, rather than
    /// being taken for a peer address and failing somewhere less obvious.
    #[tokio::test]
    async fn a_malformed_conversation_address_is_refused() {
        let directory = tempfile::tempdir().unwrap();
        let session = MobileMeshSession::start(
            identity(64),
            MobileCounterStore::new(directory.path().join("malformed").display().to_string())
                .unwrap(),
        )
        .await
        .unwrap();
        for address in ["ch:not-hex", "ch:0011", "definitely not base58 !!"] {
            assert_eq!(
                session
                    .compose_text(address.to_owned(), 1, "hello".to_owned())
                    .await,
                Err(MobileMeshError::UnknownConversation),
                "{address} should not resolve to a conversation"
            );
        }
    }

    /// Direct chat keeps working, and now reports the radio metadata of the
    /// frame each inbound message arrived on.
    #[tokio::test]
    async fn direct_chat_still_delivers_and_now_carries_radio_metadata() {
        let directory = tempfile::tempdir().unwrap();
        let alice_identity = identity(65);
        let bob_identity = identity(66);
        let alice = MobileMeshSession::start(
            alice_identity.clone(),
            MobileCounterStore::new(directory.path().join("dm-alice").display().to_string())
                .unwrap(),
        )
        .await
        .unwrap();
        let bob = MobileMeshSession::start(
            bob_identity.clone(),
            MobileCounterStore::new(directory.path().join("dm-bob").display().to_string()).unwrap(),
        )
        .await
        .unwrap();
        let bob_address = address(&bob_identity);
        alice
            .register_peers(vec![stationary(bob_address.clone())])
            .await
            .unwrap();
        bob.register_peers(vec![stationary(address(&alice_identity))])
            .await
            .unwrap();

        let batch = alice
            .compose_text(bob_address.clone(), 1, "still here".to_owned())
            .await
            .unwrap();
        assert_eq!(batch.checkpoint.conversation_address, bob_address);
        alice.commit_chat_batch(batch.batch_id).await.unwrap();

        let deadline = Instant::now() + Duration::from_secs(10);
        let received = loop {
            let alice_update = alice.poll_update();
            for frame in alice_update.outbound_frames {
                alice.complete_outbound_frame(frame.id, true).unwrap();
                bob.receive(MobileMeshRxRecord {
                    data: frame.data,
                    rssi_dbm: Some(-55),
                    lqi: None,
                    snr_cb: Some(75),
                    was_buffered: false,
                    was_acknowledged: false,
                    age_seconds: 0,
                    rx_end_ms: Some(0),
                })
                .unwrap();
            }
            let bob_update = bob.poll_update();
            let bob_chat = chat_effects(&bob);
            for frame in bob_update.outbound_frames {
                bob.complete_outbound_frame(frame.id, true).unwrap();
                alice
                    .receive(MobileMeshRxRecord {
                        data: frame.data,
                        rssi_dbm: Some(-55),
                        lqi: None,
                        snr_cb: Some(75),
                        was_buffered: false,
                        was_acknowledged: false,
                        age_seconds: 0,
                        rx_end_ms: Some(0),
                    })
                    .unwrap();
            }
            let found = bob_chat
                .mutations
                .iter()
                .find(|mutation| mutation.body.as_deref() == Some("still here"))
                .cloned();
            if let Some(found) = found {
                break found;
            }
            assert!(
                Instant::now() < deadline,
                "the direct message never arrived"
            );
            std::thread::sleep(Duration::from_millis(5));
        };

        assert_eq!(
            received.conversation_address.as_deref(),
            Some(&address(&alice_identity)[..])
        );
        // A direct sender is individually authenticated, so there is no hint
        // standing in for an identity.
        assert_eq!(received.sender_hint, None);
        assert_eq!(
            received.sender_address.as_deref(),
            Some(&address(&alice_identity)[..])
        );
        let rx = received
            .rx
            .expect("a received frame carries radio metadata");
        assert_eq!(rx.rssi_dbm, Some(-55));
        assert_eq!(rx.snr_centibels, Some(75));
        assert!(rx.source_authenticated);
    }

    /// A repeater overheard carrying a group message is reported against
    /// the message, though no acknowledgment is ever coming for it.
    #[tokio::test]
    async fn an_overheard_forward_of_a_group_message_is_reported() {
        let directory = tempfile::tempdir().unwrap();
        let alice_identity = identity(73);
        let alice = MobileMeshSession::start(
            alice_identity,
            MobileCounterStore::new(directory.path().join("echo-alice").display().to_string())
                .unwrap(),
        )
        .await
        .unwrap();
        let key = vec![0x9Bu8; 32];
        let conversation = crate::group_conversation_address(key.clone()).unwrap();
        alice
            .register_groups(group_registrations(vec![key]))
            .await
            .unwrap();
        let batch = alice
            .compose_text(conversation, 1, "is anyone there".into())
            .await
            .unwrap();
        let handle = batch.mutations[0].handle;
        alice.commit_chat_batch(batch.batch_id).await.unwrap();

        let mut echoed = false;
        let mut repeats = None;
        let deadline = Instant::now() + Duration::from_secs(10);
        while repeats.is_none() {
            let update = alice.poll_update();
            let chat = chat_effects(&alice);
            for frame in update.outbound_frames {
                alice.complete_outbound_frame(frame.id, true).unwrap();
                if echoed {
                    continue;
                }
                echoed = true;
                // What a repeater that adds no trace sends on: the same
                // frame with a flood hop spent.
                let mut forwarded = frame.data;
                let header = umsh_core::PacketHeader::parse(&forwarded).unwrap();
                let hops = header.flood_hops.expect("a group message floods");
                forwarded[1] = hops.decremented().0;
                alice
                    .receive(MobileMeshRxRecord {
                        data: forwarded,
                        rssi_dbm: Some(-70),
                        lqi: None,
                        snr_cb: Some(60),
                        was_buffered: false,
                        was_acknowledged: false,
                        age_seconds: 0,
                        rx_end_ms: Some(0),
                    })
                    .unwrap();
            }
            repeats = chat
                .repeats
                .iter()
                .find(|record| record.handle == handle)
                .cloned();
            assert!(Instant::now() < deadline, "no repeat was reported");
            std::thread::sleep(Duration::from_millis(5));
        }
        let repeats = repeats.unwrap();
        assert!(repeats.repeaters.is_empty());
        assert_eq!(repeats.anonymous_repeats, 1);
    }

    /// A fragmented group message must arrive whole.
    ///
    /// Multicast is never acknowledged, so nothing downstream may treat an ack
    /// as the signal to release the next fragment: every fragment has to reach
    /// the air on transmission alone.
    #[tokio::test]
    async fn a_fragmented_group_chat_message_arrives_whole() {
        let directory = tempfile::tempdir().unwrap();
        let alice_identity = identity(71);
        let bob_identity = identity(72);
        let alice = MobileMeshSession::start(
            alice_identity.clone(),
            MobileCounterStore::new(directory.path().join("frag-alice").display().to_string())
                .unwrap(),
        )
        .await
        .unwrap();
        let bob = MobileMeshSession::start(
            bob_identity.clone(),
            MobileCounterStore::new(directory.path().join("frag-bob").display().to_string())
                .unwrap(),
        )
        .await
        .unwrap();

        let key = vec![0x9Au8; 32];
        let conversation = crate::group_conversation_address(key.clone()).unwrap();
        alice
            .register_groups(group_registrations(vec![key.clone()]))
            .await
            .unwrap();
        bob.register_groups(group_registrations(vec![key]))
            .await
            .unwrap();

        // Comfortably past a single frame, so the engine must fragment.
        let body: String = (0..600)
            .map(|index| char::from(b'a' + (index % 26) as u8))
            .collect();
        let batch = alice
            .compose_text(conversation.clone(), 1, body.clone())
            .await
            .unwrap();
        let fragments = batch.mutations[0].fragment_count.unwrap();
        assert!(
            fragments > 1,
            "the test body must fragment, got {fragments}"
        );
        alice.commit_chat_batch(batch.batch_id).await.unwrap();

        let mut transmitted = 0;
        let mut repairs = 0;
        let mut assembled: Option<String> = None;
        let deadline = Instant::now() + Duration::from_secs(15);
        while assembled.as_deref() != Some(body.as_str()) {
            let alice_update = alice.poll_update();
            for frame in alice_update.outbound_frames {
                alice.complete_outbound_frame(frame.id, true).unwrap();
                transmitted += 1;
                bob.receive(MobileMeshRxRecord {
                    data: frame.data,
                    rssi_dbm: Some(-70),
                    lqi: None,
                    snr_cb: Some(60),
                    was_buffered: false,
                    was_acknowledged: false,
                    age_seconds: 0,
                    rx_end_ms: Some(0),
                })
                .unwrap();
            }

            let bob_update = bob.poll_update();
            let bob_chat = chat_effects(&bob);
            for frame in bob_update.outbound_frames {
                bob.complete_outbound_frame(frame.id, true).unwrap();
                // Bob has nothing to say on his own account: anything he
                // transmits is a request to have a fragment resent.
                repairs += 1;
                alice
                    .receive(MobileMeshRxRecord {
                        data: frame.data,
                        rssi_dbm: Some(-70),
                        lqi: None,
                        snr_cb: Some(60),
                        was_buffered: false,
                        was_acknowledged: false,
                        age_seconds: 0,
                        rx_end_ms: Some(0),
                    })
                    .unwrap();
            }
            for mutation in &bob_chat.mutations {
                if let Some(text) = mutation.body.as_deref() {
                    assembled = Some(text.to_owned());
                }
            }
            assert!(
                Instant::now() < deadline,
                "fragmented group message never completed \
                 ({transmitted} frame(s) transmitted of {fragments}, \
                 assembled {:?})",
                assembled.as_ref().map(|text| text.len())
            );
            std::thread::sleep(Duration::from_millis(5));
        }

        // Every fragment reached the air off the original send. Had the
        // sender stalled waiting for an acknowledgment that a multicast
        // never produces, the message could only have completed through
        // Bob asking for the rest—so a repair here would mean the
        // transmit path is ack-gated even though the transcript recovered.
        assert!(
            transmitted >= usize::from(fragments),
            "only {transmitted} of {fragments} fragment(s) were transmitted"
        );
        assert_eq!(repairs, 0, "the message needed {repairs} repair request(s)");
    }

    /// Two phones together, each with Add Peer open, exchange contacts:
    /// one asks, the other asks it back, both see one code and press Same, and
    /// each ends with the other's signed identity and nothing saved. Every
    /// frame either sends goes at the exchange's low power, a Hello is
    /// never taken for a peer, and the radio's filter learns the session
    /// key only while the session lasts.
    #[tokio::test]
    async fn two_phones_exchange_contacts() {
        use crate::meet::MobileMeetExchange;

        // Of two same-model devices whose colors are alike, one renews its
        // session key, and the other lists the old key until its row ages
        // out. Different models keep this test to one key each.
        const IPHONE: u16 = 0xFE00;
        const IPAD: u16 = 0xFE01;
        let directory = tempfile::tempdir().unwrap();
        let session = |seed: u8, name: &str| {
            let directory = directory.path().join(name);
            async move {
                let identity = identity(seed);
                let session = MobileMeshSession::start(
                    identity.clone(),
                    MobileCounterStore::new(directory.display().to_string()).unwrap(),
                )
                .await
                .unwrap();
                (session, address(&identity))
            }
        };
        let (alice, alice_address) = session(91, "meet-alice").await;
        let (bob, bob_address) = session(92, "meet-bob").await;

        struct Seen {
            state: Option<MobileMeetStateRecord>,
            hints: Vec<Vec<u8>>,
            ever_hinted: bool,
            powers: Vec<Option<i8>>,
            heard_peers: usize,
        }
        let mut seen = [(); 2].map(|()| Seen {
            state: None,
            hints: Vec::new(),
            ever_hinted: false,
            powers: Vec::new(),
            heard_peers: 0,
        });
        let phones = [&alice, &bob];
        // Moves every frame either sends to the other, as one channel would,
        // until `done` holds of what each shows.
        let air = |seen: &mut [Seen; 2], done: &dyn Fn(&[Seen; 2]) -> bool, what: &str| {
            let deadline = Instant::now() + Duration::from_secs(30);
            while !done(seen) {
                for (at, phone) in phones.iter().enumerate() {
                    let update = phone.poll_update();
                    let seen = &mut seen[at];
                    seen.heard_peers += update.peer_heard_events.len();
                    if let Some(state) = update.meet {
                        seen.state = Some(state);
                    }
                    if let Some(hints) = update.local_destination_hints {
                        seen.ever_hinted |= !hints.is_empty();
                        seen.hints = hints;
                    }
                    for outbound in update.outbound_frames {
                        phone.complete_outbound_frame(outbound.id, true).unwrap();
                        seen.powers.push(outbound.power_dbm);
                        phones[1 - at]
                            .receive(MobileMeshRxRecord {
                                data: outbound.data,
                                rssi_dbm: Some(-60),
                                lqi: None,
                                snr_cb: Some(80),
                                was_buffered: false,
                                was_acknowledged: false,
                                age_seconds: 0,
                                rx_end_ms: Some(0),
                            })
                            .unwrap();
                    }
                }
                assert!(Instant::now() < deadline, "timed out waiting for {what}");
                std::thread::sleep(Duration::from_millis(5));
            }
        };
        let exchange = |seen: &Seen| seen.state.as_ref().map(|state| state.exchange.clone());

        alice.open_meet(IPHONE).await.unwrap();
        bob.open_meet(IPAD).await.unwrap();
        air(
            &mut seen,
            &|seen| {
                seen.iter().all(|seen| {
                    seen.state
                        .as_ref()
                        .is_some_and(|state| state.devices.len() == 1)
                })
            },
            "each to list the other",
        );
        let listed = seen[0].state.as_ref().unwrap().devices[0];
        assert_eq!(listed.model, IPAD);
        assert_eq!(
            Some(listed.color_rgb),
            seen[1].state.as_ref().unwrap().own_color_rgb,
            "Alice lists Bob in the color Bob shows"
        );
        assert!(seen.iter().all(|seen| seen.ever_hinted));

        assert!(alice.ask_to_exchange(listed.id).await.unwrap());
        air(
            &mut seen,
            &|seen| {
                seen[1]
                    .state
                    .as_ref()
                    .is_some_and(|state| !state.askers.is_empty())
            },
            "Bob to be asked",
        );
        // Being asked occupies nothing: Bob is still idle, and Alice's row
        // says she asks.
        let bob_sees = seen[1].state.as_ref().unwrap();
        assert_eq!(bob_sees.exchange, MobileMeetExchange::Idle);
        let alice_at_bob = bob_sees.devices[0];
        assert!(alice_at_bob.asks);
        assert_eq!(bob_sees.askers, vec![alice_at_bob.id]);
        // Asking back accepts.
        assert!(bob.ask_to_exchange(alice_at_bob.id).await.unwrap());
        air(
            &mut seen,
            &|seen| {
                seen.iter().all(|seen| {
                    matches!(exchange(seen), Some(MobileMeetExchange::Comparing { .. }))
                })
            },
            "both to compare codes",
        );
        let code = |seen: &Seen| match exchange(seen) {
            Some(MobileMeetExchange::Comparing { code, .. }) => code,
            other => panic!("not comparing: {other:?}"),
        };
        assert_eq!(code(&seen[0]), code(&seen[1]));

        alice.confirm_code(true).await.unwrap();
        bob.confirm_code(true).await.unwrap();
        air(
            &mut seen,
            &|seen| {
                seen.iter().all(|seen| {
                    matches!(exchange(seen), Some(MobileMeetExchange::Exchanged { .. }))
                        && seen.hints.is_empty()
                })
            },
            "both to exchange and give back their session keys",
        );
        for (seen, theirs) in seen.iter().zip([&bob_address, &alice_address]) {
            let Some(MobileMeetExchange::Exchanged { contact }) = exchange(seen) else {
                unreachable!();
            };
            assert_eq!(&contact.peer_address, theirs);
            assert!(contact.signed);
            assert!(!contact.identity_bundle.is_empty());
            assert!(!seen.powers.is_empty());
            assert!(
                seen.powers
                    .iter()
                    .all(|power| *power == Some(umsh_node::meet::TX_POWER_DBM)),
                "every frame of the exchange goes at its power: {:?}",
                seen.powers
            );
            assert_eq!(seen.heard_peers, 0, "a session key was taken for a peer");
        }
    }

    /// Two phones ask a third at once: both asks wait on its rows, in the
    /// order they came, while it stays idle. Its holder taps the second,
    /// whose exchange begins; the first is told Busy and keeps its session
    /// open.
    #[tokio::test]
    async fn two_phones_ask_a_third_at_once() {
        use crate::meet::{MobileMeetEnd, MobileMeetExchange};

        const MODELS: [u16; 3] = [0xFE00, 0xFE01, 0xFE02];
        let directory = tempfile::tempdir().unwrap();
        let mut phones = Vec::new();
        for (seed, name) in [(93, "ask-ana"), (94, "ask-ben"), (95, "ask-cam")] {
            let directory = directory.path().join(name);
            phones.push(
                MobileMeshSession::start(
                    identity(seed),
                    MobileCounterStore::new(directory.display().to_string()).unwrap(),
                )
                .await
                .unwrap(),
            );
        }
        let [ana, ben, cam] = [&phones[0], &phones[1], &phones[2]];

        let mut seen: [Option<MobileMeetStateRecord>; 3] = [None, None, None];
        // Every frame any phone sends reaches the other two, until `done`
        // holds of what each shows.
        let air = |seen: &mut [Option<MobileMeetStateRecord>; 3],
                   done: &dyn Fn(&[Option<MobileMeetStateRecord>; 3]) -> bool,
                   what: &str| {
            let deadline = Instant::now() + Duration::from_secs(30);
            while !done(seen) {
                for (at, phone) in phones.iter().enumerate() {
                    let update = phone.poll_update();
                    if let Some(state) = update.meet {
                        seen[at] = Some(state);
                    }
                    for outbound in update.outbound_frames {
                        phone.complete_outbound_frame(outbound.id, true).unwrap();
                        for (to, other) in phones.iter().enumerate() {
                            if to == at {
                                continue;
                            }
                            other
                                .receive(MobileMeshRxRecord {
                                    data: outbound.data.clone(),
                                    rssi_dbm: Some(-60),
                                    lqi: None,
                                    snr_cb: Some(80),
                                    was_buffered: false,
                                    was_acknowledged: false,
                                    age_seconds: 0,
                                    rx_end_ms: Some(0),
                                })
                                .unwrap();
                        }
                    }
                }
                assert!(Instant::now() < deadline, "timed out waiting for {what}");
                std::thread::sleep(Duration::from_millis(5));
            }
        };
        let state = |seen: &[Option<MobileMeetStateRecord>; 3], at: usize| {
            seen[at].clone().expect("a meet state")
        };
        // The id `at` lists the phone of `model` under.
        let id_of = |seen: &[Option<MobileMeetStateRecord>; 3], at: usize, model: u16| {
            state(seen, at)
                .devices
                .iter()
                .find(|device| device.model == model)
                .expect("listed")
                .id
        };

        for (phone, model) in [ana, ben, cam].into_iter().zip(MODELS) {
            phone.open_meet(model).await.unwrap();
        }
        air(
            &mut seen,
            &|seen| {
                seen.iter()
                    .all(|seen| seen.as_ref().is_some_and(|state| state.devices.len() == 2))
            },
            "each to list the other two",
        );

        assert!(
            ana.ask_to_exchange(id_of(&seen, 0, MODELS[1]))
                .await
                .unwrap()
        );
        air(
            &mut seen,
            &|seen| {
                seen[1]
                    .as_ref()
                    .is_some_and(|state| state.askers.len() == 1)
            },
            "Ana's ask to reach Ben",
        );
        assert!(
            cam.ask_to_exchange(id_of(&seen, 2, MODELS[1]))
                .await
                .unwrap()
        );
        air(
            &mut seen,
            &|seen| {
                seen[1]
                    .as_ref()
                    .is_some_and(|state| state.askers.len() == 2)
            },
            "Cam's ask to reach Ben",
        );
        let ben_sees = state(&seen, 1);
        let (ana_at_ben, cam_at_ben) = (id_of(&seen, 1, MODELS[0]), id_of(&seen, 1, MODELS[2]));
        assert_eq!(ben_sees.askers, vec![ana_at_ben, cam_at_ben]);
        assert!(ben_sees.devices.iter().all(|device| device.asks));
        assert_eq!(ben_sees.exchange, MobileMeetExchange::Idle);
        assert!(matches!(
            state(&seen, 0).exchange,
            MobileMeetExchange::Asking { device } if device.model == MODELS[1]
        ));

        assert!(ben.ask_to_exchange(cam_at_ben).await.unwrap());
        air(
            &mut seen,
            &|seen| {
                [1, 2].iter().all(|&at| {
                    seen[at].as_ref().is_some_and(|state| {
                        matches!(state.exchange, MobileMeetExchange::Comparing { .. })
                    })
                }) && seen[0]
                    .as_ref()
                    .is_some_and(|state| state.ask_ended.is_some())
            },
            "Ben and Cam to compare, and Ana to be told",
        );
        let ana_sees = state(&seen, 0);
        let ended = ana_sees.ask_ended.unwrap();
        assert_eq!(ended.reason, MobileMeetEnd::Busy);
        assert_eq!(ended.device.model, MODELS[1]);
        assert_eq!(ended.seq, 0);
        assert_eq!(ana_sees.exchange, MobileMeetExchange::Idle);
        assert_eq!(ana_sees.device, None);
        assert!(state(&seen, 1).askers.is_empty());
    }

    struct NeverWoken;

    impl MobileMeshWakeListener for NeverWoken {
        fn on_update_pending(&self) {}
    }

    #[tokio::test]
    async fn a_held_session_answers_only_its_holder() {
        let directory = tempfile::tempdir().unwrap();
        let counters = MobileCounterStore::new(directory.path().display().to_string()).unwrap();
        let phone = MobileMeshSession::start(identity(40), counters)
            .await
            .unwrap();
        phone.hold(Arc::new(NeverWoken));
        phone.ping(address(&identity(41)), None).unwrap();
        // The ping's frame waits for whoever holds the session.
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            assert_eq!(
                phone.poll_update(),
                MobileMeshSessionUpdateRecord::default()
            );
            if !phone.take_update().outbound_frames.is_empty() {
                break;
            }
            assert!(Instant::now() < deadline, "the ping never left");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    #[tokio::test]
    async fn a_shut_session_refuses_everything_and_its_threads_end() {
        let directory = tempfile::tempdir().unwrap();
        let counters =
            MobileCounterStore::new(directory.path().join("counters").display().to_string())
                .unwrap();
        let store = MobileAppStore::open(directory.path().join("app.sqlite").display().to_string())
            .unwrap();
        let phone_identity = identity(42);
        store
            .insert_identity("owner".into(), address(&phone_identity), 1)
            .unwrap();
        let phone = MobileMeshSession::start(phone_identity, counters.clone())
            .await
            .unwrap();
        phone
            .clone()
            .attach_chat_store(store, "owner".into(), None)
            .unwrap();
        // A frame in flight with nobody to answer it: the pump waits on it,
        // and shutdown must not.
        phone.ping(address(&identity(43)), None).unwrap();

        tokio::time::timeout(Duration::from_secs(5), phone.shutdown())
            .await
            .expect("the session ended promptly");
        assert_eq!(
            phone.ping(address(&identity(43)), None),
            Err(MobileMeshError::SessionUnavailable)
        );
        assert_eq!(
            phone.advertise_identity(None, None).await,
            Err(MobileMeshError::SessionUnavailable)
        );

        counters.shutdown().await;
        std::fs::remove_dir_all(directory.path().join("counters")).ok();
        assert_eq!(
            counters.commit_boundary(vec![1], 7),
            Err(crate::CounterStoreError::IoFailure)
        );
        assert!(
            !directory.path().join("counters").exists(),
            "a stopped counter store wrote its directory again"
        );
    }
}
