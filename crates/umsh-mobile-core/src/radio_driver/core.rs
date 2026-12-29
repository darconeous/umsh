//! The driver's logic: a synchronous state machine. An event and the time
//! go in; effects come out, and the core names its next deadline. No
//! threads, no timers, no I/O, so every deadline and budget here is tested
//! with an explicit clock.
//!
//! Callers waiting on an operation hold the receiving end of a oneshot;
//! the core decides what each is told. What it wants done—link calls, mesh
//! session calls, publications—it returns as [`Effect`]s, in the order they
//! must happen, with the callers' [`Answers`] to deliver after them.
//!
//! The ULCP session runs one control exchange at a time, and a mesh frame
//! in flight counts as outstanding. So callers' exchanges queue here, and
//! the radio passes between them and the mesh in turns: when an exchange
//! ends, the mesh frames waiting at that moment go before the next one
//! starts. A busy mesh cannot starve an exchange, and a run of exchanges
//! cannot hold a frame for more than one of them.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::sync::Arc;

use log::Level;

use tokio::sync::oneshot;

use super::{
    MobileRadioClockRecord, MobileRadioError, MobileRadioPhase, MobileRadioProblem,
    MobileRadioStateRecord, MobileRadioTransportPhase, MobileRadioTransportStateRecord,
};
use crate::mobile_mesh::TransmitOutcome;
use crate::ulcp::{
    UlcpLocalManagementEventRecord, UlcpOperationErrorRecord, UlcpOperationFailureKind,
    UlcpPropertyPushRecord, UlcpRawTransmitDisposition, UlcpRawTransmitResultRecord,
};
use crate::{
    MobileError, MobileMeshOutboundFrameRecord, MobileMeshRxRecord, MobileUlcpSession,
    UlcpAttachMode, UlcpHostOwnership, UlcpRadioSettingsRecord, UlcpReceivedFrameRecord,
    UlcpSessionPhase, UlcpSessionUpdateRecord, describe_ulcp_frame,
};

/// The length of a radio's device key: an Ed25519 public key.
const DEVICE_KEY_LENGTH: usize = 32;

/// Busy answers in a row after which the radio is shown as busy: as many as
/// the MAC takes before it gives a frame up.
pub(crate) const BUSY_ANSWERS_SHOWN: u8 = umsh_mac::MAX_CAD_ATTEMPTS;
/// Raw transmits handed to the radio at once.
///
/// The mobile MAC needs the radio's physical transmit completion before it
/// starts its ack clock. A larger window is unsafe until the radio itself
/// owns the inter-frame receive and ack window.
pub(crate) const MAXIMUM_RAW_TRANSMITS_IN_FLIGHT: usize = 1;
/// Budget for one frame's physical transmission, from handing it to the
/// radio to the radio saying what became of it.
///
/// Generous beside the worst legitimate case—a maximum-size frame at the
/// slowest spreading factor, after the radio's channel-activity backoff—
/// because expiring early fails a send that would have succeeded. It
/// exists because the MAC awaits this completion holding its coordinator:
/// a radio that takes a frame and never reports it would park every later
/// send behind it for as long as the link stays up. The deadline bounds
/// that to one frame, loudly.
pub(crate) const RAW_TRANSMIT_TIMEOUT_MS: u64 = 30_000;
/// How long a control exchange may go unanswered before the session is
/// judged stalled.
pub(crate) const CONTROL_DEADLINE_MS: u64 = 8_000;
/// How long a release waits for the radio to confirm it let go of this
/// phone's host key. The disconnect goes ahead either way.
pub(crate) const HOST_RELEASE_TIMEOUT_MS: u64 = 2_000;
/// Reconnects a fatal protocol fault is worth before the failure sticks.
///
/// Most such faults are one bad frame—a corrupted segment, an answer that
/// arrived after its transaction was retired—and the link comes back
/// clean. A radio whose firmware genuinely disagrees with this app fails
/// the same way every time, so the budget is small: reconnecting past it
/// only hides the disagreement behind more teardowns.
pub(crate) const FATAL_FAULT_RETRY_BUDGET: u8 = 2;
/// How long an attach must hold before the next fault gets a fresh budget,
/// whether that fault ends the attach or comes after the link was lost
/// some other way. Below this the attach is part of the failure rather than proof
/// against it: a radio that attaches and at once faults would otherwise
/// refill its budget every cycle and never give up.
pub(crate) const FATAL_FAULT_BUDGET_REFILL_MS: u64 = 60_000;
/// Frames received before a mesh session exists, kept newest first for it.
/// What falls off is ordinary radio loss to the protocol's repair path.
pub(crate) const MAXIMUM_FRAMES_AWAITING_MESH_SESSION: usize = 32;
/// How long a mesh frame is worth transmitting, from when the driver took
/// it. The mesh session stops waiting for a frame's result after this
/// long and counts it failed, so sending it later would put on the air
/// what the MAC has already given up on.
pub(crate) const MESH_FRAME_LIFETIME_MS: u64 =
    crate::mobile_mesh::TRANSMIT_COMPLETION_TIMEOUT.as_millis() as u64;
/// Callers' exchanges that may wait behind the one running. More than
/// this is a caller in a loop, not a busy radio.
pub(crate) const MAXIMUM_QUEUED_EXCHANGES: usize = 16;
/// How long an exchange may wait for its turn before its caller is told
/// it timed out. A queued exchange has no control deadline of its own
/// until it starts, and the mesh turns ahead of it are bounded only frame
/// by frame.
pub(crate) const QUEUED_EXCHANGE_TIMEOUT_MS: u64 = 30_000;

/// The time an event happens at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Now {
    /// A monotonic clock, for deadlines. A wall-clock change must not
    /// decide whether a deadline passed.
    pub(crate) monotonic_ms: u64,
    /// Milliseconds since the Unix epoch, for stamping readings.
    pub(crate) wall_ms: u64,
}

/// Where a caller waits for an operation's outcome.
pub(crate) type Reply<T> = oneshot::Sender<Result<T, MobileRadioError>>;

/// One call into the ULCP session that starts an operation.
pub(crate) type SessionCall =
    Box<dyn FnOnce(&MobileUlcpSession) -> Result<UlcpSessionUpdateRecord, MobileError> + Send>;

/// Something that happened, for the core to act on.
pub(crate) enum Event {
    /// The transport carries no frames, and stands here.
    Transport(MobileRadioTransportStateRecord),
    /// The transport carries frames now. `bound_radio` says whether the
    /// radio on the other end is the one the app is bound to.
    LinkReady {
        bound_radio: bool,
    },
    /// One complete ULCP frame arrived.
    LinkReceived(Vec<u8>),
    /// Writes carrying these raw transmits failed while the link stayed
    /// up.
    LinkWritesFailed {
        raw_transaction_ids: Vec<u8>,
        problem: MobileRadioProblem,
    },
    /// The transport found the link unusable on its own account.
    LinkFault(MobileRadioProblem),
    /// The transport failed at something without losing the link.
    ReportProblem(MobileRadioProblem),
    /// A deliberate new attempt: the fault budget starts over.
    ResetRecoveryBudget,
    /// This phone's host key, once the identity is unlocked.
    HostKey(Option<[u8; 32]>),
    /// The mesh session is about to be replaced or removed.
    MeshSessionLeaving,
    /// A mesh session is in place.
    MeshSessionArrived,
    /// Frames the mesh session wants transmitted.
    MeshOutbound(Vec<MobileMeshOutboundFrameRecord>),
    Command(Command),
}

/// A request from the app.
pub(crate) enum Command {
    /// Wait for the attach to finish: answered with the state once the
    /// session is attached with nothing outstanding, or with why not.
    Attached {
        reply: Reply<MobileRadioStateRecord>,
    },
    /// Read the radio's state anew. Joins a read of the same kind that is
    /// running or queued.
    Refresh {
        kind: RefreshKind,
        call: SessionCall,
        reply: Reply<MobileRadioStateRecord>,
    },
    /// Change the radio's configuration; done when the radio confirms.
    Configure { call: SessionCall, reply: Reply<()> },
    /// Edit one of the radio's key tables, or its host domain.
    DeviceTable {
        requires_device_identity: bool,
        call: SessionCall,
        reply: Reply<()>,
    },
    /// Send a command the radio acts on without an exchange: done once
    /// sent. `abandon_binding` drops the app's binding to the radio
    /// afterwards, for a radio about to erase itself.
    Immediate {
        call: SessionCall,
        abandon_binding: bool,
        reply: Reply<()>,
    },
    /// One local management exchange, answered by the event that ends it.
    LocalManagement {
        dfu: bool,
        call: SessionCall,
        reply: Reply<UlcpLocalManagementEventRecord>,
    },
    /// Write this phone's host key into the radio. Answered once sent; the
    /// exchange it starts holds the radio until the attach that follows
    /// has settled.
    Claim { reply: Reply<()> },
    /// Clear this phone's host key from the radio before letting it go.
    ReleaseHost { reply: oneshot::Sender<()> },
}

/// What a refresh reads. A caller joins only a read of its own kind: a
/// positioning read does not answer for the whole state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RefreshKind {
    Full,
    Positioning,
}

/// A caller's control exchange, waiting for its turn.
enum Exchange {
    Refresh {
        kind: RefreshKind,
        call: SessionCall,
        waiters: Vec<Reply<MobileRadioStateRecord>>,
    },
    Configure {
        call: SessionCall,
        reply: Reply<()>,
    },
    DeviceTable {
        requires_device_identity: bool,
        call: SessionCall,
        reply: Reply<()>,
    },
    LocalManagement {
        dfu: bool,
        call: SessionCall,
        reply: Reply<UlcpLocalManagementEventRecord>,
    },
    Claim {
        reply: Reply<()>,
    },
}

impl Exchange {
    /// The callers of a refresh of `kind`, for another to join.
    fn refresh_waiters_of(
        &mut self,
        kind: RefreshKind,
    ) -> Option<&mut Vec<Reply<MobileRadioStateRecord>>> {
        match self {
            Self::Refresh {
                kind: queued,
                waiters,
                ..
            } if *queued == kind => Some(waiters),
            _ => None,
        }
    }

    /// Whether every caller has stopped waiting. A Kotlin caller whose
    /// coroutine was cancelled closes its end; a Swift caller never does.
    fn abandoned(&self) -> bool {
        match self {
            Self::Refresh { waiters, .. } => waiters.iter().all(oneshot::Sender::is_closed),
            Self::Configure { reply, .. }
            | Self::DeviceTable { reply, .. }
            | Self::Claim { reply } => reply.is_closed(),
            Self::LocalManagement { reply, .. } => reply.is_closed(),
        }
    }

    /// Answer every caller with `error`.
    fn fail(self, error: MobileRadioError, answers: &mut Answers) {
        match self {
            Self::Refresh { waiters, .. } => {
                for waiter in waiters {
                    answers.push(waiter, Err(error.clone()));
                }
            }
            Self::Configure { reply, .. }
            | Self::DeviceTable { reply, .. }
            | Self::Claim { reply } => {
                answers.push(reply, Err(error));
            }
            Self::LocalManagement { reply, .. } => {
                answers.push(reply, Err(error));
            }
        }
    }
}

struct QueuedExchange {
    exchange: Exchange,
    queued_at_ms: u64,
}

/// What one event or deadline came to.
#[must_use]
pub(crate) struct Round {
    pub(crate) effects: Vec<Effect>,
    /// To be delivered once the effects are carried out and the state is
    /// published: a caller that reads the driver's state on being answered
    /// finds what the answer speaks of.
    pub(crate) answers: Answers,
}

/// Callers' outcomes, waiting to be delivered.
#[derive(Default)]
pub(crate) struct Answers(Vec<Box<dyn FnOnce() + Send>>);

impl Answers {
    /// Answer `reply` with `outcome` when the round ends.
    pub(crate) fn push<T: Send + 'static>(&mut self, reply: oneshot::Sender<T>, outcome: T) {
        self.0.push(Box::new(move || {
            let _ = reply.send(outcome);
        }));
    }

    /// Answer everyone, in the order their outcomes were decided.
    pub(crate) fn deliver(self) {
        for answer in self.0 {
            answer();
        }
    }
}

/// What the core wants done, in order.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Effect {
    /// Queue one complete ULCP frame on the link.
    Send {
        frame: Vec<u8>,
        raw_transaction_id: Option<u8>,
    },
    /// Discard partly framed input and anything queued to send.
    ResetFraming,
    /// Tear the link down. `retry` says whether the core would spend a
    /// reconnect on it.
    Invalidate {
        retry: bool,
    },
    /// The radio attached: the transport may remember it.
    DidAttach,
    /// The bound radio reported its own name.
    DidReportName(String),
    /// The radio is erasing itself: drop the binding, keep the link.
    AbandonBinding,
    /// The radio confirmed DFU entry: stop reconnecting to it.
    DidEnterDfu,
    /// Hand a received frame to the mesh session.
    MeshReceive(MobileMeshRxRecord),
    /// Report a mesh frame's physical transmit result.
    MeshComplete {
        frame_id: u64,
        outcome: TransmitOutcome,
    },
    /// Fail every frame the mesh session is waiting on.
    MeshFailOutbound,
    /// The longest frame's airtime at the radio's settings.
    MeshFrameTime(u32),
    /// The radio's state changed.
    State(Box<MobileRadioStateRecord>),
    Pushed(UlcpPropertyPushRecord),
    HostReleased(Vec<u8>),
}

/// One mesh frame on its way to the radio.
#[derive(Clone, Debug)]
struct MeshFrame {
    id: u64,
    data: Vec<u8>,
    /// Transmit without the radio's channel-activity check: an immediate
    /// ack.
    nocca: bool,
    /// The time on the radio's reception clock that bounds `nocca`.
    nocca_until: Option<u32>,
    power_dbm: Option<i8>,
    /// Which mesh session the frame came from, so a completion never
    /// reaches the one that replaced it.
    session: u64,
    /// When the driver took the frame, for [`MESH_FRAME_LIFETIME_MS`].
    taken_at_ms: u64,
    /// The order the driver took frames in, for the mesh's turns.
    sequence: u64,
}

impl MeshFrame {
    /// Whether the mesh session has stopped waiting on this frame.
    fn expired(&self, now: Now) -> bool {
        now.monotonic_ms.saturating_sub(self.taken_at_ms) >= MESH_FRAME_LIFETIME_MS
    }
}

/// What a transport's report says became of the teardown a fault asked
/// for.
enum Teardown {
    /// Still coming down: an offered reconnect may yet happen.
    Underway,
    /// Over, with nothing following it.
    Rested,
    /// The transport is bringing the link back.
    Reconnecting,
    /// The transport has a failure of its own to show instead.
    Superseded,
}

impl Teardown {
    fn of(report: &MobileRadioTransportStateRecord) -> Self {
        use MobileRadioTransportPhase as Phase;
        match report.phase {
            Phase::Disconnecting => Self::Underway,
            Phase::Idle => Self::Rested,
            // A failure the transport does not explain is the fault's own.
            Phase::Failed if report.problem.is_none() => Self::Rested,
            Phase::Failed | Phase::Unavailable => Self::Superseded,
            Phase::Scanning
            | Phase::Discovered
            | Phase::Connecting
            | Phase::Pairing
            | Phase::Attaching
            | Phase::Reconnecting
            | Phase::WaitingForRadio => Self::Reconnecting,
        }
    }
}

struct InFlight {
    frame: MeshFrame,
    deadline_ms: u64,
}

/// A fatal fault on its way to settling: the link has been invalidated,
/// and the transport's next report decides what the user sees.
struct Fault {
    problem: MobileRadioProblem,
    /// The core offered a reconnect, which it spends if the transport
    /// takes it.
    retry_offered: bool,
    /// The transport reported a resting state, so the failure stands
    /// until something new begins.
    settled: bool,
}

struct HostRelease {
    waiters: Vec<oneshot::Sender<()>>,
    /// The radio being released, announced when it confirms.
    device_key: Option<Vec<u8>>,
    deadline_ms: u64,
}

struct LocalManagement {
    reply: Reply<UlcpLocalManagementEventRecord>,
    dfu: bool,
}

/// Work an update asks for that itself applies an update. It runs once the
/// update that asked has been applied in full, and before the state is
/// published, so one update is never applied inside another.
enum Deferred {
    AutoEnable {
        generation: u64,
        settings: UlcpRadioSettingsRecord,
    },
    RestartForHostKey {
        generation: u64,
    },
    AutoClaim {
        generation: u64,
    },
    PumpRawTransmits {
        generation: u64,
    },
}

/// Why an update could not be applied.
enum ApplyError {
    LinkDown,
    DeviceKey,
    UnknownRawTransaction(u8),
}

impl std::fmt::Display for ApplyError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LinkDown => formatter.write_str("the link is down"),
            Self::DeviceKey => formatter.write_str("a device key of the wrong length"),
            Self::UnknownRawTransaction(id) => {
                write!(
                    formatter,
                    "raw transmit result for unknown transaction {id}"
                )
            }
        }
    }
}

impl std::fmt::Display for CallError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Session(cause) => write!(formatter, "{cause}"),
            Self::Apply(error) => write!(formatter, "{error}"),
        }
    }
}

impl ApplyError {
    fn for_caller(&self) -> MobileRadioError {
        match self {
            Self::LinkDown => MobileRadioError::RadioUnavailable,
            Self::DeviceKey | Self::UnknownRawTransaction(_) => {
                MobileRadioError::IncompatibleProtocol
            }
        }
    }
}

/// A session call that failed, or whose update could not be applied.
enum CallError {
    Session(MobileError),
    Apply(ApplyError),
}

impl CallError {
    fn for_caller(&self) -> MobileRadioError {
        match self {
            Self::Session(cause) => MobileRadioError::Refused { error: *cause },
            Self::Apply(error) => error.for_caller(),
        }
    }
}

pub(crate) struct DriverCore {
    session: Arc<MobileUlcpSession>,
    /// The session administers a radio rather than tethering to it. Such a
    /// session never reconnects, claims, or turns the transmitter on, and
    /// edits the radio's own tables whoever its host is.
    administrative: bool,
    /// The state as it stands; published when it differs from `published`.
    state: MobileRadioStateRecord,
    published: MobileRadioStateRecord,
    /// The transport's latest report, for its name and identifier.
    transport: MobileRadioTransportStateRecord,
    /// The transport identifier of the radio `state.battery` came from:
    /// the reading outlives the link only for that radio.
    battery_link_id: Option<String>,
    link_up: bool,
    bound_radio: bool,
    /// Bumped whenever the link comes up or goes down. Deferred work
    /// carries the value it was armed under, so work armed against one
    /// link never acts on the next.
    generation: u64,
    host_key: Option<[u8; 32]>,
    fault_retries_remaining: u8,
    /// When the current attach began, for the budget refill.
    attached_at_ms: Option<u64>,
    fault: Option<Fault>,
    /// The name last reported to the transport, so it hears each once.
    reported_name: Option<String>,
    /// The generation `DidAttach` was last sent for.
    attach_announced: Option<u64>,

    /// Callers waiting for the attach to finish.
    attach_waiters: Vec<Reply<MobileRadioStateRecord>>,
    /// The session on this link reached attached with nothing outstanding.
    attach_settled: bool,
    /// The refresh running, by kind, and its callers.
    running_refresh: Option<RefreshKind>,
    refresh_waiters: Vec<Reply<MobileRadioStateRecord>>,
    configuration: Option<Reply<()>>,
    device_table: Option<Reply<()>>,
    local_management: Option<LocalManagement>,
    host_release: Option<HostRelease>,
    /// Callers' exchanges waiting for their turn, oldest first.
    exchanges: VecDeque<QueuedExchange>,
    /// Control work ended, or a queued entry left, since the mesh last had
    /// a turn: the frames waiting go before the next exchange.
    mesh_turn_owed: bool,
    /// Mesh frames taken before this belong to the mesh's turn: they were
    /// waiting when the last exchange ended, and go before the next.
    mesh_turn_ends_before: u64,
    next_frame_sequence: u64,

    /// Each outstanding control transaction keeps the deadline it was
    /// given when first seen; unsolicited traffic and raw transmits
    /// cannot extend it.
    control_deadlines: BTreeMap<u8, u64>,
    /// The control transactions the running exchange started, the stages
    /// its answers led to among them: what answers it.
    exchange_transactions: BTreeSet<u8>,
    /// Those started beside it, by an immediate command or the driver's
    /// own work. Their answers are not the exchange's.
    side_transactions: BTreeSet<u8>,
    /// A call beside the exchange is being applied.
    calling_aside: bool,
    /// The call that starts an exchange is being applied.
    starting_exchange: bool,
    /// The last refusal among the running exchange's answers.
    exchange_refusal: Option<UlcpOperationErrorRecord>,
    /// One of the running exchange's answers could not be used.
    exchange_mismatch: bool,

    /// Mesh frames taken while the radio could not carry them. They wait
    /// for the next attach, as they would have in the mesh session's own
    /// queue.
    backlog: VecDeque<MeshFrame>,
    /// Mesh frames for the radio as it is now.
    pending_raw: VecDeque<MeshFrame>,
    in_flight: BTreeMap<u8, InFlight>,
    /// How many raw transmits in a row have found the channel busy.
    busy_answers: u8,

    auto_enable_generation: Option<u64>,
    auto_claim_generation: Option<u64>,
    host_key_restart_generation: Option<u64>,

    /// Which mesh session is in place, when one is.
    mesh_session: Option<u64>,
    next_mesh_session: u64,
    frames_awaiting_mesh_session: VecDeque<MobileMeshRxRecord>,
    frame_time_ms: Option<u32>,

    deferred: VecDeque<Deferred>,
    effects: Vec<Effect>,
    /// What this round's callers are to be told.
    answers: Answers,
}

impl DriverCore {
    pub(crate) fn new(session: Arc<MobileUlcpSession>) -> Self {
        let state = MobileRadioStateRecord::idle();
        let administrative = session.attach_mode() == UlcpAttachMode::Administrative;
        Self {
            session,
            administrative,
            transport: MobileRadioTransportStateRecord {
                phase: MobileRadioTransportPhase::Idle,
                name: None,
                link_id: None,
                problem: None,
            },
            published: state.clone(),
            state,
            battery_link_id: None,
            link_up: false,
            bound_radio: false,
            generation: 0,
            host_key: None,
            fault_retries_remaining: Self::fault_retry_budget(administrative),
            attached_at_ms: None,
            fault: None,
            reported_name: None,
            attach_announced: None,
            attach_waiters: Vec::new(),
            attach_settled: false,
            running_refresh: None,
            refresh_waiters: Vec::new(),
            configuration: None,
            device_table: None,
            local_management: None,
            host_release: None,
            exchanges: VecDeque::new(),
            mesh_turn_owed: false,
            mesh_turn_ends_before: 0,
            next_frame_sequence: 0,
            control_deadlines: BTreeMap::new(),
            exchange_transactions: BTreeSet::new(),
            side_transactions: BTreeSet::new(),
            calling_aside: false,
            starting_exchange: false,
            exchange_refusal: None,
            exchange_mismatch: false,
            backlog: VecDeque::new(),
            pending_raw: VecDeque::new(),
            in_flight: BTreeMap::new(),
            busy_answers: 0,
            auto_enable_generation: None,
            auto_claim_generation: None,
            host_key_restart_generation: None,
            mesh_session: None,
            next_mesh_session: 0,
            frames_awaiting_mesh_session: VecDeque::new(),
            frame_time_ms: None,
            deferred: VecDeque::new(),
            effects: Vec::new(),
            answers: Answers::default(),
        }
    }

    pub(crate) fn state(&self) -> &MobileRadioStateRecord {
        &self.state
    }

    /// Reconnects a fatal fault is worth. An administrative session has
    /// none: the user is at the radio, and trying again is theirs to do.
    fn fault_retry_budget(administrative: bool) -> u8 {
        if administrative {
            0
        } else {
            FATAL_FAULT_RETRY_BUDGET
        }
    }

    /// Act on one event.
    pub(crate) fn handle(&mut self, event: Event, now: Now) -> Round {
        match event {
            Event::Transport(report) => self.transport_changed(report, now),
            Event::LinkReady { bound_radio } => self.link_ready(bound_radio, now),
            Event::LinkReceived(frame) => self.link_received(frame, now),
            Event::LinkWritesFailed {
                raw_transaction_ids,
                problem,
            } => self.link_writes_failed(raw_transaction_ids, problem),
            Event::LinkFault(problem) => self.fatal(problem, now),
            Event::ReportProblem(problem) => {
                self.log(Level::Warn, format_args!("transport problem: {problem:?}"));
                self.state.problem = Some(problem);
            }
            Event::ResetRecoveryBudget => {
                self.fault_retries_remaining = Self::fault_retry_budget(self.administrative);
            }
            Event::HostKey(key) => self.set_host_key(key, now),
            Event::MeshSessionLeaving => self.mesh_session_leaving(),
            Event::MeshSessionArrived => self.mesh_session_arrived(),
            Event::MeshOutbound(frames) => self.mesh_outbound(frames, now),
            Event::Command(command) => self.command(command, now),
        }
        self.finish(now)
    }

    /// Act on every deadline that has passed by `now`.
    pub(crate) fn tick(&mut self, now: Now) -> Round {
        let at = now.monotonic_ms;
        // First, so an exchange that has waited its limit is answered as
        // such rather than started by whatever else this tick frees.
        self.expire_queued_exchanges(at);
        if self
            .host_release
            .as_ref()
            .is_some_and(|release| release.deadline_ms <= at)
        {
            self.log(
                Level::Warn,
                format_args!("release: the radio did not answer in time"),
            );
            self.finish_host_release(false);
        }
        let expired: Vec<u8> = self
            .in_flight
            .iter()
            .filter(|(_, in_flight)| in_flight.deadline_ms <= at)
            .map(|(&id, _)| id)
            .collect();
        for transaction_id in expired {
            self.raw_transmit_timed_out(transaction_id, now);
        }
        if self
            .control_deadline()
            .is_some_and(|deadline| deadline <= at)
        {
            self.log(
                Level::Warn,
                format_args!(
                    "ulcp: no response for {}s, parked at {:?} host {:?}",
                    CONTROL_DEADLINE_MS / 1000,
                    self.state.phase,
                    self.state.host,
                ),
            );
            self.finish_stranded_operations();
            self.fatal(MobileRadioProblem::SynchronizationStalled, now);
        }
        self.finish(now)
    }

    /// The earliest monotonic time at which `tick` has work.
    pub(crate) fn next_deadline(&self) -> Option<u64> {
        [
            self.control_deadline(),
            self.in_flight.values().map(|f| f.deadline_ms).min(),
            self.host_release.as_ref().map(|r| r.deadline_ms),
            // The oldest entry is the first to expire.
            self.exchanges
                .front()
                .map(|queued| queued.queued_at_ms + QUEUED_EXCHANGE_TIMEOUT_MS),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    fn control_deadline(&self) -> Option<u64> {
        self.control_deadlines.values().copied().min()
    }

    /// Run deferred work, pass the radio between exchanges and the mesh,
    /// publish the state if it changed, and hand over the round.
    fn finish(&mut self, now: Now) -> Round {
        loop {
            while let Some(work) = self.deferred.pop_front() {
                self.run_deferred(work, now);
            }
            if !self.take_turns(now) {
                break;
            }
        }
        if self.published != self.state {
            self.published = self.state.clone();
            self.effects
                .push(Effect::State(Box::new(self.state.clone())));
        }
        Round {
            effects: std::mem::take(&mut self.effects),
            answers: std::mem::take(&mut self.answers),
        }
    }

    /// Where this driver's log lines go: the companion link's, or an
    /// administrative session's.
    pub(crate) fn log_target(&self) -> &'static str {
        if self.administrative {
            "umsh_mobile_core::radio_driver::administrative"
        } else {
            "umsh_mobile_core::radio_driver"
        }
    }

    /// The lines carry no address, location, or message text: frame kinds,
    /// transaction IDs, lengths, phases, and status names.
    fn log(&self, level: Level, line: fmt::Arguments<'_>) {
        log::log!(target: self.log_target(), level, "{line}");
    }

    // ------------------------------------------------------------------
    // Turns between control exchanges and mesh frames
    // ------------------------------------------------------------------

    /// One step of passing the radio between callers' exchanges and the
    /// mesh. Returns whether it did anything, so the caller asks again.
    ///
    /// When control work ends—the attach and what follows it, or a
    /// caller's exchange—the mesh frames waiting at that moment form a
    /// turn and go first. The next queued exchange starts once the radio
    /// has nothing outstanding and that turn is done.
    fn take_turns(&mut self, now: Now) -> bool {
        if self.control_busy() {
            self.mesh_turn_owed = true;
            return false;
        }
        if self.mesh_turn_owed {
            self.mesh_turn_owed = false;
            self.mesh_turn_ends_before = self.next_frame_sequence;
            self.pump_raw_transmits(now);
            return true;
        }
        if !self.mesh_idle_for_exchange() {
            return false;
        }
        let Some(queued) = self.exchanges.pop_front() else {
            return false;
        };
        if queued.exchange.abandoned() {
            self.log(
                Level::Info,
                format_args!("queued exchange skipped: its caller stopped waiting"),
            );
        } else {
            self.start_exchange(queued.exchange, now);
        }
        // Whatever became of the entry—it ran, ended inside its own call,
        // was skipped, or could no longer run—the frames it held back get
        // their turn before the next.
        self.mesh_turn_owed = true;
        true
    }

    /// Whether the radio is held for a control exchange.
    fn control_busy(&self) -> bool {
        self.exchange_running() || !self.control_deadlines.is_empty()
    }

    /// Whether the mesh leaves the radio free for an exchange: the link is
    /// up, no mesh frame is in flight, and the mesh's turn is done. Control
    /// work is the caller's to check.
    fn mesh_idle_for_exchange(&self) -> bool {
        self.link_up && self.in_flight.is_empty() && !self.mesh_turn_pending()
    }

    /// Whether frames of the mesh's turn are still waiting and can go.
    fn mesh_turn_pending(&self) -> bool {
        self.state.phase == MobileRadioPhase::Attached
            && self
                .pending_raw
                .front()
                .is_some_and(|frame| self.frame_goes_first(frame))
    }

    /// Whether `frame` may go now: always with no exchange waiting, and
    /// otherwise only ahead of it.
    fn frame_may_go(&self, frame: &MeshFrame) -> bool {
        self.exchanges.is_empty() || self.frame_goes_first(frame)
    }

    /// Whether `frame` goes ahead of a waiting exchange: it is part of the
    /// mesh's turn.
    fn frame_goes_first(&self, frame: &MeshFrame) -> bool {
        frame.sequence < self.mesh_turn_ends_before
    }

    /// Fail the entries that have waited their limit. Entries are in
    /// arrival order, so they expire from the front. A caller who joined a
    /// queued refresh shares that entry's clock.
    fn expire_queued_exchanges(&mut self, at: u64) {
        while let Some(queued) = self
            .exchanges
            .pop_front_if(|queued| queued.queued_at_ms + QUEUED_EXCHANGE_TIMEOUT_MS <= at)
        {
            queued
                .exchange
                .fail(MobileRadioError::TimedOut, &mut self.answers);
            // The frames it held back get their turn.
            self.mesh_turn_owed = true;
        }
    }

    /// Fail every queued exchange's callers.
    fn fail_queued_exchanges(&mut self, error: &MobileRadioError) {
        for queued in self.exchanges.drain(..) {
            queued.exchange.fail(error.clone(), &mut self.answers);
        }
    }

    // ------------------------------------------------------------------
    // Transport
    // ------------------------------------------------------------------

    /// The transport carries no frames, and says where it stands.
    ///
    /// A fault the core declared settles here. If the transport takes the
    /// reconnect the core offered, a retry is spent and the reconnect
    /// shows. If it comes to rest instead, the failure shows, and stands
    /// through the teardown until something new begins: the disconnect
    /// that follows a failure must not overwrite it.
    ///
    /// A transport can report a reconnect of its own before it hears that
    /// the core offered none: the invalidation trails whatever the
    /// transport had already queued. That reconnect is about to be called
    /// off, so the failure holds through it.
    fn transport_changed(&mut self, report: MobileRadioTransportStateRecord, now: Now) {
        if self.link_up {
            self.link_up = false;
            self.retire_session(now);
        }
        let mut state = MobileRadioStateRecord::transport(&report);
        // The last battery reading stays, marked as from an earlier link,
        // while the transport still names the radio it came from. Any other
        // radio, or none, starts without one.
        if report.link_id.is_some() && report.link_id == self.battery_link_id {
            state.battery = self.state.battery.take();
            state.battery_read_at_ms = self.state.battery_read_at_ms;
            state.battery_cached = state.battery.is_some();
        } else {
            self.battery_link_id = None;
        }
        if let Some(mut fault) = self.fault.take() {
            let teardown = match Teardown::of(&report) {
                Teardown::Reconnecting if !fault.retry_offered && !fault.settled => {
                    Teardown::Underway
                }
                teardown => teardown,
            };
            match teardown {
                teardown @ (Teardown::Underway | Teardown::Rested) => {
                    fault.settled |= matches!(teardown, Teardown::Rested);
                    if fault.settled || !fault.retry_offered {
                        state.phase = MobileRadioPhase::Failed;
                        state.problem = Some(fault.problem.clone());
                    } else {
                        state.phase = MobileRadioPhase::Reconnecting;
                        state.problem = None;
                    }
                    state.name = state.name.or_else(|| self.state.name.clone());
                    self.fault = Some(fault);
                }
                Teardown::Reconnecting => self.spend_offered_retry(&fault),
                Teardown::Superseded => {}
            }
        }
        // The phase and the problem only: the name is the radio's own,
        // which its owner may have chosen.
        if state.phase != self.state.phase || state.problem != self.state.problem {
            self.log(
                Level::Info,
                format_args!(
                    "transport: {:?}→{:?} problem {:?}",
                    self.state.phase, state.phase, state.problem
                ),
            );
        }
        self.state = state;
        self.transport = report;
        if Self::rests(self.state.phase) {
            self.fail_attach_waiters();
        }
    }

    /// Whether a transport in `phase` has stopped trying to reach the
    /// radio.
    fn rests(phase: MobileRadioPhase) -> bool {
        matches!(
            phase,
            MobileRadioPhase::Idle | MobileRadioPhase::Unavailable | MobileRadioPhase::Failed
        )
    }

    /// Tell everyone waiting for the attach that it is not coming, with
    /// whatever the state says went wrong.
    fn fail_attach_waiters(&mut self) {
        for reply in self.attach_waiters.drain(..) {
            self.answers.push(
                reply,
                Err(MobileRadioError::LinkFailed {
                    problem: self.state.problem.clone(),
                }),
            );
        }
    }

    /// The link is coming back after `fault`: spend the reconnect the
    /// fault offered, unless the failure had already come to rest and this
    /// is a new attempt.
    fn spend_offered_retry(&mut self, fault: &Fault) {
        if fault.retry_offered && !fault.settled {
            self.fault_retries_remaining = self.fault_retries_remaining.saturating_sub(1);
            self.log(
                Level::Warn,
                format_args!(
                    "fault: reconnecting; {} retries left",
                    self.fault_retries_remaining
                ),
            );
        }
    }

    /// The transport carries frames: start the ULCP session over it.
    fn link_ready(&mut self, bound_radio: bool, now: Now) {
        self.link_up = true;
        self.bound_radio = bound_radio;
        // A transport that came straight back without saying so still took
        // the reconnect. The budget must not depend on how it reports.
        if let Some(fault) = self.fault.take() {
            self.spend_offered_retry(&fault);
        }
        self.reported_name = None;
        self.generation = self.generation.wrapping_add(1);
        self.begin_synchronization(now);
    }

    /// One complete ULCP frame arrived.
    ///
    /// Consuming the frame and applying what it produced fail for unrelated
    /// reasons—a frame this session cannot read, against a value inside a
    /// frame it read fine—so they are reported apart.
    fn link_received(&mut self, frame: Vec<u8>, now: Now) {
        if !self.link_up {
            // Left over from a link the core already let go of.
            return;
        }
        let update = match self.session.consume(frame.clone()) {
            Ok(update) => update,
            Err(MobileError::UlcpUnexpectedCommand) => {
                // A well-formed command this session does not handle—an
                // unsolicited notification from newer firmware—is not a
                // broken link. Ignoring it costs at most one operation
                // that times out; tearing the link down costs the session.
                self.log(
                    Level::Info,
                    format_args!(
                        "ulcp: ignoring unhandled command {}",
                        describe_ulcp_frame(frame)
                    ),
                );
                return;
            }
            Err(MobileError::UlcpUnexpectedFrame) => {
                // A well-formed frame with no place here: an answer to a
                // transaction nothing waits on, or a radio answering twice.
                // The session refuses it before touching any state, so
                // ignoring it orphans nothing, while closing the link would
                // turn a stray frame into a lost session.
                self.log(
                    Level::Info,
                    format_args!(
                        "ulcp: ignoring frame nothing is waiting on {}",
                        describe_ulcp_frame(frame)
                    ),
                );
                return;
            }
            Err(cause) => {
                self.log(
                    Level::Warn,
                    format_args!(
                        "fatal: invalid frame cause={cause} frame=[{}]",
                        describe_ulcp_frame(frame)
                    ),
                );
                self.fatal(MobileRadioProblem::InvalidFrame, now);
                return;
            }
        };
        if let Err(error) = self.apply(update, now) {
            self.log(
                Level::Warn,
                format_args!(
                    "fatal: unusable value cause={error} frame=[{}]",
                    describe_ulcp_frame(frame)
                ),
            );
            self.fatal(MobileRadioProblem::UnusableValue, now);
        }
    }

    /// Writes carrying these raw transmits failed while the link stayed up.
    /// Their tickets are released here: the MAC awaits each completion
    /// holding its coordinator, so one dropped ticket parks every later
    /// send.
    fn link_writes_failed(&mut self, transaction_ids: Vec<u8>, problem: MobileRadioProblem) {
        if !self.link_up {
            // Writes a teardown discarded: their frames were failed when
            // the link was let go.
            return;
        }
        self.log(
            Level::Warn,
            format_args!(
                "link writes failed: {} raw transmits, {problem:?}",
                transaction_ids.len()
            ),
        );
        self.pending_raw.clear();
        for transaction_id in &transaction_ids {
            self.in_flight.remove(transaction_id);
        }
        let _ = self.session.abandon_raw_transmits(transaction_ids);
        if self.mesh_session.is_some() {
            self.effects.push(Effect::MeshFailOutbound);
        }
        self.state.problem = Some(problem);
    }

    /// Tear the link down: its framing or session state can no longer be
    /// trusted. Ordinary status failures and rejected operations never come
    /// here.
    ///
    /// The teardown is not giving up. Most such faults are one bad frame,
    /// so while the budget lasts the core offers the transport a reconnect;
    /// whether one happens is the transport's to say.
    fn fatal(&mut self, problem: MobileRadioProblem, now: Now) {
        if !self.link_up && self.fault.as_ref().is_some_and(|fault| !fault.settled) {
            // The link is already being torn down for a fault; whatever
            // else went wrong with it is the same incident.
            self.log(
                Level::Warn,
                format_args!("fault while settling another: {problem:?}"),
            );
            return;
        }
        // A fault after a session that held is a new incident.
        self.credit_held_attach(now);
        let retry = self.fault_retries_remaining > 0;
        self.log(
            Level::Warn,
            format_args!(
                "fatal ULCP fault: {problem:?}; retries left {}",
                self.fault_retries_remaining
            ),
        );
        self.link_up = false;
        self.retire_session(now);
        // A retry shows as the reconnect it is: a failure the app is
        // about to undo would flash an error the user cannot act on.
        self.state.phase = if retry {
            MobileRadioPhase::Reconnecting
        } else {
            MobileRadioPhase::Failed
        };
        self.state.problem = (!retry).then(|| problem.clone());
        if !retry {
            self.fail_attach_waiters();
        }
        self.fault = Some(Fault {
            problem,
            retry_offered: retry,
            settled: false,
        });
        self.effects.push(Effect::Invalidate { retry });
    }

    /// End the ULCP session in progress, because the link went or because
    /// a new session is starting over it: release everything that was
    /// waiting on the radio and retire the generation, so work armed
    /// against this session cannot act on the next.
    fn retire_session(&mut self, now: Now) {
        self.generation = self.generation.wrapping_add(1);
        // The attach is over however it ended. One that held earns the next
        // incident a fresh budget whether it ended in a fault or in an
        // ordinary loss of the link. Leaving the stamp would let a fault in
        // the next attach's handshake claim credit for how long this one
        // held.
        self.credit_held_attach(now);
        self.attached_at_ms = None;
        self.finish_pending_operations();
        // With the link gone there is nothing left to wait for.
        self.finish_host_release(false);
        let _ = self.session.reset();
        self.abandon_outstanding_mesh_frames();
        self.auto_enable_generation = None;
        self.auto_claim_generation = None;
        self.control_deadlines.clear();
        self.side_transactions.clear();
        self.busy_answers = 0;
        self.attach_announced = None;
        self.attach_settled = false;
        // The reading came from this session. It stays, as an earlier one,
        // until the next session reports its own.
        self.state.battery_cached = self.state.battery.is_some();
    }

    /// Refill the fault budget if the current attach held long enough to
    /// count as proof against the last incident.
    fn credit_held_attach(&mut self, now: Now) {
        if self
            .attached_at_ms
            .is_some_and(|at| now.monotonic_ms.saturating_sub(at) >= FATAL_FAULT_BUDGET_REFILL_MS)
        {
            self.fault_retries_remaining = Self::fault_retry_budget(self.administrative);
        }
    }

    fn begin_synchronization(&mut self, now: Now) {
        if !self.link_up {
            return;
        }
        // Whatever the transport was part-way through belongs to the
        // session being replaced, not the one starting here.
        self.retire_session(now);
        self.effects.push(Effect::ResetFraming);
        let host_key = self.host_key.map(|key| key.to_vec());
        let result = self
            .session
            .begin(host_key)
            .map_err(CallError::Session)
            .and_then(|update| self.apply(update, now).map_err(CallError::Apply));
        if let Err(error) = result {
            self.log(
                Level::Warn,
                format_args!("fatal: the session could not start: {error}"),
            );
            self.fatal(MobileRadioProblem::SessionStartFailed, now);
        }
    }

    fn set_host_key(&mut self, key: Option<[u8; 32]>, now: Now) {
        let had_key = self.host_key.is_some();
        self.host_key = key;
        // A link can attach before the identity unlocks. The session then
        // finds no key and parks awaiting a host, with nothing to judge it
        // again. Start over now that the key exists; a radio with another
        // owner still parks.
        if key.is_some()
            && !had_key
            && self.link_up
            && self.state.phase == MobileRadioPhase::AwaitingHost
        {
            self.begin_synchronization(now);
        }
    }

    // ------------------------------------------------------------------
    // Applying the ULCP session's updates
    // ------------------------------------------------------------------

    /// Fold one update from the ULCP session into the state, and carry out
    /// what it asks, in the order its effects must happen.
    fn apply(&mut self, mut update: UlcpSessionUpdateRecord, now: Now) -> Result<(), ApplyError> {
        if !self.link_up {
            return Err(ApplyError::LinkDown);
        }
        self.fold_snapshot(&update, now)?;
        self.note_refusals(&update);
        let automatic = self.automatic_work(&update);
        if let Some(result) = update.raw_transmit_result.take() {
            self.finish_raw_transmit(result)?;
        }
        for received in std::mem::take(&mut update.received_frames) {
            self.deliver_received(received);
        }
        if let Some(event) = update.management_event.take() {
            let entered_dfu = self.local_management.as_ref().is_some_and(|m| m.dfu)
                && event.status_code == Some(0);
            self.finish_local_management(Ok(event));
            // The radio is leaving for its bootloader: nothing more is
            // asked of it, and the binding is not remembered again.
            if entered_dfu {
                return Ok(());
            }
        }
        for push in std::mem::take(&mut update.pushed_properties) {
            self.effects.push(Effect::Pushed(push));
        }

        let raw_transaction_id = match update.outbound_frames.len() {
            1 => update.raw_transmit_started_transaction_id,
            _ => None,
        };
        for frame in std::mem::take(&mut update.outbound_frames) {
            self.effects.push(Effect::Send {
                frame,
                raw_transaction_id,
            });
        }
        // A completed attach is the app's intent to stay bound to this
        // radio: the transport remembers it and arms reconnect.
        if update.snapshot.phase == UlcpSessionPhase::Attached
            && self.attach_announced != Some(self.generation)
        {
            self.attach_announced = Some(self.generation);
            self.effects.push(Effect::DidAttach);
        }
        self.deferred.extend(automatic);
        self.finish_waiters(&update);
        self.track_control_deadlines(&update, now);

        // Mesh frames wait out a control exchange: the session starts a
        // raw transmit only when nothing else is outstanding.
        if update.pending_control_transactions.is_empty() && !self.pending_raw.is_empty() {
            self.deferred.push_back(Deferred::PumpRawTransmits {
                generation: self.generation,
            });
        }
        Ok(())
    }

    /// Bring the state up to the session's snapshot: phase, host, name,
    /// key, and what the radio last read out.
    fn fold_snapshot(
        &mut self,
        update: &UlcpSessionUpdateRecord,
        now: Now,
    ) -> Result<(), ApplyError> {
        let snapshot = &update.snapshot;
        let previous_phase = self.state.phase;
        let previous_host = self.state.host;
        self.state.phase = match snapshot.phase {
            UlcpSessionPhase::Idle => MobileRadioPhase::Attaching,
            UlcpSessionPhase::Synchronizing => MobileRadioPhase::Synchronizing,
            UlcpSessionPhase::AwaitingHost => MobileRadioPhase::AwaitingHost,
            UlcpSessionPhase::Claiming => MobileRadioPhase::Provisioning,
            UlcpSessionPhase::Configuring => MobileRadioPhase::Configuring,
            UlcpSessionPhase::Attached => MobileRadioPhase::Attached,
            UlcpSessionPhase::Releasing => MobileRadioPhase::Disconnecting,
        };
        self.state.host = snapshot.host_ownership;
        if self.state.phase != previous_phase || self.state.host != previous_host {
            self.log(Level::Info, format_args!(
                "ulcp: {previous_phase:?}→{:?} host {previous_host:?}→{:?} generation={} waiting={}",
                self.state.phase,
                self.state.host,
                snapshot.generation,
                update.waiting_for_responses,
            ));
        }
        if self.state.phase == MobileRadioPhase::Attached
            && previous_phase != MobileRadioPhase::Attached
        {
            // How long this attach holds says whether the next fault is a
            // new incident or the same one still going.
            self.attached_at_ms = Some(now.monotonic_ms);
            // Frames that waited out the link go now. An immediate reply
            // among them has long missed its slot, and its deadline is on a
            // clock the radio may have restarted since: it listens first,
            // like any other frame.
            for frame in self.backlog.iter_mut().chain(self.pending_raw.iter_mut()) {
                frame.nocca = false;
                frame.nocca_until = None;
            }
            self.pending_raw.append(&mut self.backlog);
        }
        // The radio's own answer is the only authoritative name; the
        // transport's cached one does not follow a rename.
        if let Some(reported) = &snapshot.device_name
            && self.bound_radio
            && self.reported_name.as_ref() != Some(reported)
        {
            self.reported_name = Some(reported.clone());
            self.effects.push(Effect::DidReportName(reported.clone()));
        }
        if snapshot.device_name.is_some() {
            self.state.name.clone_from(&snapshot.device_name);
        } else if self.state.name.is_none() {
            self.state.name.clone_from(&self.transport.name);
        }
        if snapshot
            .device_key
            .as_ref()
            .is_some_and(|key| key.len() != DEVICE_KEY_LENGTH)
        {
            return Err(ApplyError::DeviceKey);
        }
        self.state.device_key.clone_from(&snapshot.device_key);
        // Present only on the update that carries a new reading. Absent
        // means no news: the previous reading and its time stand, rather
        // than a stale value being stamped as current.
        if let Some(battery) = &snapshot.battery {
            self.state.battery = Some(battery.clone());
            self.state.battery_read_at_ms = Some(now.wall_ms);
            self.state.battery_cached = false;
            self.battery_link_id.clone_from(&self.transport.link_id);
        }
        // Carried on every update: the radio ends an alert on its own, and
        // the control has to follow the radio, not what was last asked.
        self.state.alert = snapshot.alert;
        // Reported once, like battery: an epoch means nothing without the
        // instant it arrived.
        if let Some(time) = snapshot.time {
            self.state.clock = Some(MobileRadioClockRecord {
                epoch_seconds: time.epoch_seconds,
                read_at_ms: now.wall_ms,
            });
        }
        // Mirrored like the alert: a position is state.
        self.state.position.clone_from(&snapshot.gnss);
        if let Some(frame_ms) = snapshot
            .provisioning
            .as_ref()
            .and_then(|provisioning| provisioning.frame_time_ms)
            && self.frame_time_ms != Some(frame_ms)
        {
            self.frame_time_ms = Some(frame_ms);
            if self.mesh_session.is_some() {
                self.effects.push(Effect::MeshFrameTime(frame_ms));
            }
        }
        self.state.provisioning.clone_from(&snapshot.provisioning);
        // Any word from the radio clears the banner.
        self.state.problem = None;
        Ok(())
    }

    /// Show an operation the radio refused, or answered in a form the
    /// session could not use. Neither is a link fault. A device-table edit
    /// reports through its own caller instead: a full table is an answer
    /// for that screen, not a radio problem.
    fn note_refusals(&mut self, update: &UlcpSessionUpdateRecord) {
        if let Some(error) = &update.operation_error {
            self.log(
                Level::Warn,
                format_args!(
                    "ulcp: operation rejected: {} {} ({})",
                    error.operation, error.status_name, error.status_code
                ),
            );
            if self.device_table.is_none() {
                self.state.problem = Some(MobileRadioProblem::OperationRejected {
                    operation: error.operation.clone(),
                    status_code: error.status_code,
                    status_name: error.status_name.clone(),
                });
            }
        }
        // The radio acted, and the two disagree about the reply's shape.
        if let Some(mismatch) = &update.mismatched_response {
            self.log(
                Level::Warn,
                format_args!(
                    "ulcp: answer not understood: {} answered with property {:#x} command {}",
                    mismatch.operation, mismatch.property_id, mismatch.command
                ),
            );
            if self.device_table.is_none() {
                self.state.problem = Some(MobileRadioProblem::UnrecognizedAnswer);
            }
        }
    }

    /// What the driver does on its own account once the session settles,
    /// each at most once per session generation.
    fn automatic_work(&mut self, update: &UlcpSessionUpdateRecord) -> Vec<Deferred> {
        // An administrative session leaves the radio as it finds it. A
        // radio being set up may have its transmitter off on purpose, and
        // the session refuses a claim outright.
        if self.administrative || update.waiting_for_responses {
            return Vec::new();
        }
        let snapshot = &update.snapshot;
        let generation = self.generation;
        let mut work = Vec::new();
        // An attach is meant to give a usable radio: turn the transmitter
        // on if the radio's own profile has it off.
        if snapshot.phase == UlcpSessionPhase::Attached
            && matches!(
                snapshot.host_ownership,
                UlcpHostOwnership::Ours | UlcpHostOwnership::Unsupported
            )
            && self.auto_enable_generation != Some(snapshot.generation)
            && let Some(provisioning) = &snapshot.provisioning
            && !provisioning.phy_enabled
        {
            self.auto_enable_generation = Some(snapshot.generation);
            work.push(Deferred::AutoEnable {
                generation,
                settings: UlcpRadioSettingsRecord {
                    device_name: provisioning
                        .supports_device_name
                        .then(|| snapshot.device_name.clone())
                        .flatten(),
                    phy_enabled: true,
                    frequency_khz: provisioning.frequency_khz,
                    transmit_power_dbm: provisioning.transmit_power_dbm,
                    bandwidth_hz: provisioning.bandwidth_hz,
                    spreading_factor: provisioning.spreading_factor,
                    coding_rate_denom: provisioning.coding_rate_denom,
                    duty_cycle_limit: provisioning.duty_cycle_limit,
                },
            });
        }
        if snapshot.phase != UlcpSessionPhase::AwaitingHost || self.host_key.is_none() {
            return work;
        }
        // The key arrived while the first synchronization was still in
        // flight, so the parked state is stale the moment it is reported.
        // `set_host_key` covers the opposite order.
        if snapshot.host_ownership == UlcpHostOwnership::LocalIdentityUnavailable
            && self.host_key_restart_generation != Some(snapshot.generation)
        {
            self.host_key_restart_generation = Some(snapshot.generation);
            work.push(Deferred::RestartForHostKey { generation });
        }
        // The host domain is volatile: a radio boots with no host key. A
        // radio bound in the app is the user's decision, so the phone takes
        // it, from another host too: the last claim wins. A refused claim
        // is not retried in a loop.
        if matches!(
            snapshot.host_ownership,
            UlcpHostOwnership::Unclaimed | UlcpHostOwnership::OtherHost
        ) && self.bound_radio
            && self.auto_claim_generation != Some(snapshot.generation)
        {
            self.auto_claim_generation = Some(snapshot.generation);
            work.push(Deferred::AutoClaim { generation });
        }
        work
    }

    /// The radio said what became of a raw transmit.
    fn finish_raw_transmit(
        &mut self,
        result: UlcpRawTransmitResultRecord,
    ) -> Result<(), ApplyError> {
        // A frame given up on was abandoned in the session too, which
        // refuses its late answer before it reaches here. One the session
        // still expected and the driver does not know is a disagreement.
        let Some(in_flight) = self.in_flight.remove(&result.transaction_id) else {
            return Err(ApplyError::UnknownRawTransaction(result.transaction_id));
        };
        match result.disposition {
            UlcpRawTransmitDisposition::Sent => {
                self.busy_answers = 0;
                self.complete_mesh_frame(&in_flight.frame, TransmitOutcome::Sent);
            }
            // The MAC waits and tries again. Trying again here would keep it
            // from hearing the frame that held the channel, which may be one
            // it has to answer.
            UlcpRawTransmitDisposition::Retry => {
                self.busy_answers = self.busy_answers.saturating_add(1);
                self.complete_mesh_frame(&in_flight.frame, TransmitOutcome::ChannelBusy);
                if self.busy_answers >= BUSY_ANSWERS_SHOWN {
                    self.state.problem = Some(MobileRadioProblem::RadioBusy);
                }
            }
            UlcpRawTransmitDisposition::Rejected => {
                self.complete_mesh_frame(&in_flight.frame, TransmitOutcome::Failed);
                self.log(
                    Level::Warn,
                    format_args!(
                        "raw transmit rejected: {} ({})",
                        result.status_name, result.status_code
                    ),
                );
                self.state.problem = Some(MobileRadioProblem::TransmissionRejected {
                    status_code: result.status_code,
                    status_name: result.status_name,
                });
            }
        }
        Ok(())
    }

    /// Hand a frame the radio received to the mesh session.
    fn deliver_received(&mut self, received: UlcpReceivedFrameRecord) {
        let record = MobileMeshRxRecord {
            data: received.data,
            rssi_dbm: received.rssi_dbm,
            lqi: received.lqi,
            snr_cb: received.snr_cb,
            was_buffered: received.was_buffered,
            was_acknowledged: received.was_acknowledged,
            age_seconds: received.age_seconds,
            rx_end_ms: received.rx_end_ms,
        };
        if self.mesh_session.is_some() {
            self.effects.push(Effect::MeshReceive(record));
        } else {
            // A link can deliver frames before the app installs the mesh
            // session. Keep a bounded window, newest kept.
            self.frames_awaiting_mesh_session.push_back(record);
            while self.frames_awaiting_mesh_session.len() > MAXIMUM_FRAMES_AWAITING_MESH_SESSION {
                self.frames_awaiting_mesh_session.pop_front();
            }
        }
    }

    /// Answer the callers whose operation this update settles.
    ///
    /// An exchange ends once nothing is outstanding: the session holds an
    /// exchange's next stage while anything is, an immediate command
    /// included. What it ends with is only what its own transactions were
    /// answered with, so an answer to a command sent beside it never
    /// reaches its caller.
    fn finish_waiters(&mut self, update: &UlcpSessionUpdateRecord) {
        let answered_aside = self.attribute_transactions(update);
        if update.waiting_for_responses {
            return;
        }
        let snapshot = &update.snapshot;
        if snapshot.phase == UlcpSessionPhase::Releasing {
            self.finish_host_release(snapshot.host_ownership == UlcpHostOwnership::Unclaimed);
        }
        if snapshot.phase != UlcpSessionPhase::Attached {
            return;
        }
        // The attach is over once whatever its inspection asked has
        // landed: a caller waiting on it needs a radio, not a link.
        if !self.attach_settled {
            self.attach_settled = true;
            let rejection = if answered_aside {
                None
            } else {
                update.operation_error.as_ref().map(rejected).or_else(|| {
                    update
                        .mismatched_response
                        .as_ref()
                        .map(|_| MobileRadioError::UnrecognizedAnswer)
                })
            };
            for reply in self.attach_waiters.drain(..) {
                self.answers.push(
                    reply,
                    match &rejection {
                        Some(error) => Err(error.clone()),
                        None => Ok(self.state.clone()),
                    },
                );
            }
        }
        let refusal = self.exchange_refusal.take();
        let mismatch = std::mem::take(&mut self.exchange_mismatch)
            .then_some(MobileRadioError::UnrecognizedAnswer);
        self.exchange_transactions.clear();
        let rejection = refusal.as_ref().map(rejected).or_else(|| mismatch.clone());
        if self.running_refresh.is_some() {
            self.finish_refresh(rejection.clone().map_or(Ok(()), Err));
        }
        if let Some(reply) = self.configuration.take() {
            self.answers.push(reply, rejection.map_or(Ok(()), Err));
        }
        if let Some(reply) = self.device_table.take() {
            let outcome = device_table_outcome(refusal.as_ref(), self.administrative).or(mismatch);
            self.answers.push(reply, outcome.map_or(Ok(()), Err));
        }
    }

    /// Sort the control transactions `update` answered and started between
    /// the running exchange and the work beside it, and keep what answered
    /// the exchange. Returns whether it answered work beside the exchange.
    fn attribute_transactions(&mut self, update: &UlcpSessionUpdateRecord) -> bool {
        let completed = update.completed_control_transaction;
        let answered_exchange = completed.is_some_and(|id| self.exchange_transactions.remove(&id));
        let answered_aside = completed.is_some_and(|id| self.side_transactions.remove(&id));
        // Pending now and not before, or reissued under the ID just
        // answered.
        let started = update
            .pending_control_transactions
            .iter()
            .copied()
            .filter(|id| Some(*id) == completed || !self.control_deadlines.contains_key(id));
        if self.calling_aside {
            self.side_transactions.extend(started);
        } else if self.exchange_running() {
            // A stage the session held for an answer to work beside the
            // exchange is the exchange's all the same.
            self.exchange_transactions.extend(started);
        }
        if answered_exchange || (self.starting_exchange && !self.calling_aside) {
            if let Some(refusal) = &update.operation_error {
                self.exchange_refusal = Some(refusal.clone());
            }
            self.exchange_mismatch |= update.mismatched_response.is_some();
        }
        answered_aside
    }

    /// Keep one deadline per outstanding control transaction: the one it
    /// was given when first seen.
    fn track_control_deadlines(&mut self, update: &UlcpSessionUpdateRecord, now: Now) {
        if let Some(completed) = update.completed_control_transaction {
            self.control_deadlines.remove(&completed);
        }
        let pending = &update.pending_control_transactions;
        self.control_deadlines.retain(|id, _| pending.contains(id));
        for &id in pending {
            self.control_deadlines
                .entry(id)
                .or_insert(now.monotonic_ms + CONTROL_DEADLINE_MS);
        }
    }

    fn run_deferred(&mut self, work: Deferred, now: Now) {
        match work {
            Deferred::AutoEnable {
                generation,
                settings,
            } => {
                if generation != self.generation
                    || !self.link_up
                    || self.state.phase != MobileRadioPhase::Attached
                {
                    return;
                }
                let result =
                    self.call_aside(Box::new(move |session| session.configure(settings)), now);
                if result.is_err() {
                    self.log(
                        Level::Warn,
                        format_args!("could not enable the radio's transmitter"),
                    );
                    self.state.problem = Some(MobileRadioProblem::AutoEnableFailed);
                }
            }
            Deferred::RestartForHostKey { generation } => {
                if generation != self.generation
                    || !self.link_up
                    || self.host_key.is_none()
                    || self.state.phase != MobileRadioPhase::AwaitingHost
                {
                    return;
                }
                self.log(
                    Level::Info,
                    format_args!(
                        "radio parked without a phone identity that has since arrived; \
                     synchronizing again"
                    ),
                );
                self.begin_synchronization(now);
            }
            Deferred::AutoClaim { generation } => {
                if generation != self.generation || !self.link_up {
                    return;
                }
                self.log(
                    Level::Info,
                    format_args!("bound radio awaiting a host; claiming"),
                );
                // A refused claim reports through the state.
                let _ = self.claim(now);
            }
            Deferred::PumpRawTransmits { generation } => {
                if generation == self.generation {
                    self.pump_raw_transmits(now);
                }
            }
        }
    }

    // ------------------------------------------------------------------
    // Raw transmits
    // ------------------------------------------------------------------

    fn mesh_outbound(&mut self, frames: Vec<MobileMeshOutboundFrameRecord>, now: Now) {
        let Some(session) = self.mesh_session else {
            return;
        };
        let ready = self.link_up && self.state.phase == MobileRadioPhase::Attached;
        if !ready {
            // Nothing drains the backlog while the radio is away, so what
            // has outlived its use goes here rather than piling up.
            let held = self.backlog.len();
            self.backlog.retain(|frame| !frame.expired(now));
            let discarded = held - self.backlog.len();
            if discarded > 0 {
                self.log(
                    Level::Warn,
                    format_args!(
                        "{discarded} mesh frames discarded: they waited {}s for the radio",
                        MESH_FRAME_LIFETIME_MS / 1000
                    ),
                );
            }
        }
        let taken: Vec<MeshFrame> = frames
            .into_iter()
            .map(|frame| {
                let sequence = self.next_frame_sequence;
                self.next_frame_sequence += 1;
                MeshFrame {
                    id: frame.id,
                    data: frame.data,
                    nocca: frame.nocca,
                    nocca_until: frame.nocca_until,
                    power_dbm: frame.power_dbm,
                    session,
                    taken_at_ms: now.monotonic_ms,
                    sequence,
                }
            })
            .collect();
        if ready {
            self.pending_raw.extend(taken);
            self.pump_raw_transmits(now);
        } else {
            self.backlog.extend(taken);
        }
    }

    /// Start what the radio can take now, dropping a frame the session
    /// will not start rather than tearing anything down.
    fn pump_raw_transmits(&mut self, now: Now) {
        if !self.link_up || self.state.phase != MobileRadioPhase::Attached {
            return;
        }
        while let Err(error) = self.start_raw_transmits(now) {
            if !self.link_up {
                return;
            }
            // One unsendable frame; the link and session stay. Its ticket
            // fails, and later frames may still go.
            let Some(dropped) = self.pending_raw.pop_front() else {
                return;
            };
            self.log(
                Level::Warn,
                format_args!("raw transmit could not start: {error}"),
            );
            self.complete_mesh_frame(&dropped, TransmitOutcome::Failed);
            self.state.problem = Some(MobileRadioProblem::TransmissionUnsendable);
        }
    }

    fn start_raw_transmits(&mut self, now: Now) -> Result<(), CallError> {
        while self.in_flight.len() < MAXIMUM_RAW_TRANSMITS_IN_FLIGHT
            && self.control_deadlines.is_empty()
            && self
                .pending_raw
                .front()
                .is_some_and(|frame| self.frame_may_go(frame))
            && let Some(frame) = self.pending_raw.pop_front()
        {
            if frame.expired(now) {
                // The mesh session has already counted it failed, so there
                // is no ticket left to fail.
                self.log(
                    Level::Warn,
                    format_args!(
                        "mesh frame {} discarded: it waited {}s for the radio",
                        frame.id,
                        MESH_FRAME_LIFETIME_MS / 1000
                    ),
                );
                continue;
            }
            // A frame that does not start goes back to the front, where
            // the caller finds it.
            let started = self
                .session
                .transmit_raw(
                    frame.data.clone(),
                    frame.nocca,
                    frame.nocca_until,
                    frame.power_dbm,
                )
                .and_then(|update| {
                    update
                        .raw_transmit_started_transaction_id
                        .filter(|id| !self.in_flight.contains_key(id))
                        .map(|id| (id, update))
                        .ok_or(MobileError::InvalidUlcpFrame)
                });
            let (transaction_id, update) = match started {
                Ok(started) => started,
                Err(cause) => {
                    self.pending_raw.push_front(frame);
                    return Err(CallError::Session(cause));
                }
            };
            self.in_flight.insert(
                transaction_id,
                InFlight {
                    frame,
                    deadline_ms: now.monotonic_ms + RAW_TRANSMIT_TIMEOUT_MS,
                },
            );
            // Trying again is no sign that the channel cleared.
            let busy = self.state.problem == Some(MobileRadioProblem::RadioBusy);
            if let Err(error) = self.apply(update, now) {
                if let Some(in_flight) = self.in_flight.remove(&transaction_id) {
                    self.pending_raw.push_front(in_flight.frame);
                }
                return Err(CallError::Apply(error));
            }
            if busy {
                self.state.problem = Some(MobileRadioProblem::RadioBusy);
            }
        }
        Ok(())
    }

    /// Give up on a frame the radio took and never reported. The link is
    /// left alone; only this frame's ticket fails, which releases the MAC.
    ///
    /// The session gives up on it too. Otherwise it would go on expecting
    /// the answer, and refuse every exchange that needs nothing outstanding
    /// until the link dropped.
    fn raw_transmit_timed_out(&mut self, transaction_id: u8, now: Now) {
        let Some(in_flight) = self.in_flight.remove(&transaction_id) else {
            return;
        };
        self.log(Level::Warn, format_args!(
            "raw transmit timed out after {}s: transaction {transaction_id} mesh frame {} {} bytes",
            RAW_TRANSMIT_TIMEOUT_MS / 1000,
            in_flight.frame.id,
            in_flight.frame.data.len(),
        ));
        let _ = self.session.abandon_raw_transmits(vec![transaction_id]);
        self.complete_mesh_frame(&in_flight.frame, TransmitOutcome::Failed);
        self.state.problem = Some(MobileRadioProblem::TransmissionUnreported);
        self.pump_raw_transmits(now);
    }

    fn complete_mesh_frame(&mut self, frame: &MeshFrame, outcome: TransmitOutcome) {
        // A frame from a session since replaced has nobody to tell.
        if self.mesh_session == Some(frame.session) {
            self.effects.push(Effect::MeshComplete {
                frame_id: frame.id,
                outcome,
            });
        }
    }

    /// Abandon every mesh frame in the radio's hands, queued or in flight,
    /// and fail the mesh session's tickets for them.
    ///
    /// The MAC awaits each ticket holding its coordinator, so a frame
    /// dropped without failing its ticket wedges the mesh session: every
    /// later send queues behind it. Any path that walks away from the
    /// frames it carried comes through here.
    fn abandon_outstanding_mesh_frames(&mut self) {
        if self.pending_raw.is_empty() && self.in_flight.is_empty() {
            return;
        }
        self.log(
            Level::Info,
            format_args!(
                "abandoning mesh frames: queued={} in flight={}",
                self.pending_raw.len(),
                self.in_flight.len()
            ),
        );
        self.pending_raw.clear();
        self.in_flight.clear();
        if self.mesh_session.is_some() {
            self.effects.push(Effect::MeshFailOutbound);
        }
    }

    // ------------------------------------------------------------------
    // The mesh session
    // ------------------------------------------------------------------

    /// The mesh session is going: fail what the radio holds for it, while
    /// it is still there to be told.
    fn mesh_session_leaving(&mut self) {
        if self.mesh_session.take().is_none() {
            return;
        }
        // A frame still in flight stays there for the radio's answer, which
        // no longer reaches anyone.
        let held = self.backlog.len() + self.pending_raw.len() + self.in_flight.len();
        self.backlog.clear();
        self.pending_raw.clear();
        if held > 0 {
            self.effects.push(Effect::MeshFailOutbound);
        }
    }

    fn mesh_session_arrived(&mut self) {
        self.next_mesh_session = self.next_mesh_session.wrapping_add(1);
        self.mesh_session = Some(self.next_mesh_session);
        if let Some(frame_ms) = self.frame_time_ms {
            self.effects.push(Effect::MeshFrameTime(frame_ms));
        }
        for record in self.frames_awaiting_mesh_session.drain(..) {
            self.effects.push(Effect::MeshReceive(record));
        }
    }

    // ------------------------------------------------------------------
    // Commands
    // ------------------------------------------------------------------

    fn command(&mut self, command: Command, now: Now) {
        match command {
            Command::Attached { reply } => self.await_attach(reply),
            Command::Refresh { kind, call, reply } => self.refresh(kind, call, reply, now),
            Command::Configure { call, reply } => {
                self.enqueue(Exchange::Configure { call, reply }, now);
            }
            Command::DeviceTable {
                requires_device_identity,
                call,
                reply,
            } => self.enqueue(
                Exchange::DeviceTable {
                    requires_device_identity,
                    call,
                    reply,
                },
                now,
            ),
            Command::LocalManagement { dfu, call, reply } => {
                self.enqueue(Exchange::LocalManagement { dfu, call, reply }, now);
            }
            Command::Claim { reply } => self.enqueue(Exchange::Claim { reply }, now),
            Command::ReleaseHost { reply } => self.release_host(reply, now),
            // Sent at once, queue or not, so a misbehaving radio can always
            // be reset. One that expects an answer holds the next queued
            // exchange until it comes.
            Command::Immediate {
                call,
                abandon_binding,
                reply,
            } => {
                if !self.link_up {
                    self.answers
                        .push(reply, Err(MobileRadioError::RadioUnavailable));
                    return;
                }
                if let Err(error) = self.call_aside(call, now) {
                    self.answers.push(reply, Err(error.for_caller()));
                    return;
                }
                // After the update, which may announce the attach again:
                // dropping the binding last is what sticks. The link stays
                // up so the command reaches the radio.
                if abandon_binding {
                    self.effects.push(Effect::AbandonBinding);
                }
                self.answers.push(reply, Ok(()));
            }
        }
    }

    /// Answer at once if the attach is over, or if the transport has
    /// stopped trying; otherwise wait through whatever it is doing.
    fn await_attach(&mut self, reply: Reply<MobileRadioStateRecord>) {
        if self.link_up && self.attach_settled {
            self.answers.push(reply, Ok(self.state.clone()));
        } else if !self.link_up && Self::rests(self.state.phase) {
            self.answers.push(
                reply,
                Err(MobileRadioError::LinkFailed {
                    problem: self.state.problem.clone(),
                }),
            );
        } else {
            self.attach_waiters.push(reply);
        }
    }

    fn call(&mut self, call: SessionCall, now: Now) -> Result<(), CallError> {
        let update = call(&self.session).map_err(CallError::Session)?;
        self.apply(update, now).map_err(CallError::Apply)
    }

    /// Start a caller's exchange: what the call starts is the exchange's.
    fn call_for_exchange(&mut self, call: SessionCall, now: Now) -> Result<(), CallError> {
        self.starting_exchange = true;
        let result = self.call(call, now);
        self.starting_exchange = false;
        result
    }

    /// Send something beside any exchange running: what it starts, and what
    /// answers it, are not the exchange's.
    fn call_aside(&mut self, call: SessionCall, now: Now) -> Result<(), CallError> {
        self.calling_aside = true;
        let result = self.call(call, now);
        self.calling_aside = false;
        result
    }

    /// A refresh joins one of its own kind, running or queued, and
    /// otherwise waits its turn.
    fn refresh(
        &mut self,
        kind: RefreshKind,
        call: SessionCall,
        reply: Reply<MobileRadioStateRecord>,
        now: Now,
    ) {
        if self.running_refresh == Some(kind) {
            self.refresh_waiters.push(reply);
            return;
        }
        if let Some(waiters) = self
            .exchanges
            .iter_mut()
            .find_map(|queued| queued.exchange.refresh_waiters_of(kind))
        {
            waiters.push(reply);
            return;
        }
        self.enqueue(
            Exchange::Refresh {
                kind,
                call,
                waiters: vec![reply],
            },
            now,
        );
    }

    /// Take a caller's exchange: refused at once if it could not run now,
    /// or if too many already wait, and otherwise queued. It starts when
    /// its turn comes (`take_turns`), at once if nothing is in the way.
    fn enqueue(&mut self, exchange: Exchange, now: Now) {
        if let Err(error) = self.precondition(&exchange) {
            exchange.fail(error, &mut self.answers);
            return;
        }
        if self.exchanges.len() >= MAXIMUM_QUEUED_EXCHANGES {
            self.log(
                Level::Warn,
                format_args!("exchange refused: {MAXIMUM_QUEUED_EXCHANGES} already waiting"),
            );
            exchange.fail(MobileRadioError::OperationInProgress, &mut self.answers);
            return;
        }
        self.exchanges.push_back(QueuedExchange {
            exchange,
            queued_at_ms: now.monotonic_ms,
        });
    }

    /// What an exchange needs of the radio, checked when it arrives and
    /// again when it starts, with the same errors either way.
    fn precondition(&self, exchange: &Exchange) -> Result<(), MobileRadioError> {
        match exchange {
            Exchange::Refresh { .. } | Exchange::Configure { .. } => {
                if !self.link_up {
                    return Err(MobileRadioError::RadioUnavailable);
                }
            }
            Exchange::LocalManagement { .. } => {
                if !self.link_up || self.state.phase != MobileRadioPhase::Attached {
                    return Err(MobileRadioError::RadioUnavailable);
                }
            }
            Exchange::DeviceTable {
                requires_device_identity,
                ..
            } => {
                // A tethered radio's tables are this phone's to edit once
                // it holds the radio. An administered radio's are its own
                // domain, whoever its host is.
                if !self.link_up
                    || self.state.phase != MobileRadioPhase::Attached
                    || (!self.administrative && self.state.host != UlcpHostOwnership::Ours)
                {
                    return Err(MobileRadioError::RadioUnavailable);
                }
                if *requires_device_identity
                    && !self
                        .state
                        .provisioning
                        .as_ref()
                        .is_some_and(|provisioning| provisioning.supports_device_identity)
                {
                    return Err(MobileRadioError::Unsupported);
                }
            }
            Exchange::Claim { .. } => {
                self.claim_precondition()?;
            }
        }
        Ok(())
    }

    /// Start a queued exchange whose turn has come.
    fn start_exchange(&mut self, exchange: Exchange, now: Now) {
        if let Err(error) = self.precondition(&exchange) {
            self.log(
                Level::Warn,
                format_args!("queued exchange no longer possible: {error}"),
            );
            exchange.fail(error, &mut self.answers);
            return;
        }
        match exchange {
            Exchange::Refresh {
                kind,
                call,
                waiters,
            } => {
                self.running_refresh = Some(kind);
                self.refresh_waiters = waiters;
                if let Err(error) = self.call_for_exchange(call, now) {
                    self.finish_refresh(Err(error.for_caller()));
                }
            }
            Exchange::Configure { call, reply } => {
                self.configuration = Some(reply);
                if let Err(error) = self.call_for_exchange(call, now)
                    && let Some(reply) = self.configuration.take()
                {
                    self.answers.push(reply, Err(error.for_caller()));
                }
            }
            // Resolved by the update that carries its outcome.
            Exchange::DeviceTable { call, reply, .. } => {
                self.device_table = Some(reply);
                if let Err(error) = self.call_for_exchange(call, now)
                    && let Some(reply) = self.device_table.take()
                {
                    self.answers.push(reply, Err(error.for_caller()));
                }
            }
            Exchange::LocalManagement { dfu, call, reply } => {
                self.local_management = Some(LocalManagement { reply, dfu });
                // An exchange with nothing to ask completes inside the call.
                if let Err(error) = self.call_for_exchange(call, now) {
                    self.finish_local_management(Err(error.for_caller()));
                }
            }
            // Answered once sent. The attach that follows holds the radio
            // through its control transactions, so nothing queued starts
            // until it has settled.
            Exchange::Claim { reply } => {
                let outcome = self.claim(now);
                self.answers.push(reply, outcome);
            }
        }
    }

    /// Whether a caller's control exchange is still running. The ULCP
    /// session runs one at a time, and refuses another until it ends.
    fn exchange_running(&self) -> bool {
        self.running_refresh.is_some()
            || self.configuration.is_some()
            || self.device_table.is_some()
            || self.local_management.is_some()
    }

    /// The host key a claim would write, or why there can be none now.
    fn claim_precondition(&self) -> Result<[u8; 32], MobileRadioError> {
        let Some(host_key) = self.host_key.filter(|_| self.link_up) else {
            return Err(MobileRadioError::IdentityUnavailable);
        };
        if !matches!(
            self.state.host,
            UlcpHostOwnership::Unclaimed | UlcpHostOwnership::OtherHost
        ) {
            return Err(MobileRadioError::TakeoverNotAllowed);
        }
        Ok(host_key)
    }

    fn claim(&mut self, now: Now) -> Result<(), MobileRadioError> {
        let host_key = match self.claim_precondition() {
            Ok(host_key) => host_key,
            Err(error) => {
                self.log(
                    Level::Warn,
                    format_args!(
                        "claim: refused ({error}); link up={} host key={} host state {:?}",
                        self.link_up,
                        self.host_key.is_some(),
                        self.state.host
                    ),
                );
                return Err(error);
            }
        };
        self.log(
            Level::Info,
            format_args!(
                "claim: writing host key from host state {:?}",
                self.state.host
            ),
        );
        self.call_aside(
            Box::new(move |session| session.claim(host_key.to_vec())),
            now,
        )
        .map_err(|error| {
            self.state.problem = Some(MobileRadioProblem::ClaimFailed);
            error.for_caller()
        })
    }

    /// Hand the radio back before letting it go: clear this phone's host
    /// key, so the radio stops queueing for a phone that has left. Ends
    /// when the radio answers, the link goes, or the deadline passes.
    ///
    /// It goes ahead of everything. The radio is being let go, so the
    /// exchange running and those queued are failed rather than left
    /// waiting for a link that is about to drop.
    fn release_host(&mut self, reply: oneshot::Sender<()>, now: Now) {
        if let Some(release) = &mut self.host_release {
            release.waiters.push(reply);
            return;
        }
        if !self.link_up || self.state.host != UlcpHostOwnership::Ours {
            self.answers.push(reply, ());
            return;
        }
        self.finish_pending_operations();
        self.host_release = Some(HostRelease {
            waiters: vec![reply],
            device_key: self.state.device_key.clone(),
            deadline_ms: now.monotonic_ms + HOST_RELEASE_TIMEOUT_MS,
        });
        self.log(
            Level::Info,
            format_args!("release: clearing the radio's host key"),
        );
        if let Err(error) = self.call_aside(Box::new(|session| session.release()), now) {
            self.log(Level::Warn, format_args!("release: not sent ({error})"));
            self.finish_host_release(false);
        }
    }

    // ------------------------------------------------------------------
    // Finishing waiters
    // ------------------------------------------------------------------

    fn finish_refresh(&mut self, outcome: Result<(), MobileRadioError>) {
        self.running_refresh = None;
        for reply in self.refresh_waiters.drain(..) {
            self.answers
                .push(reply, outcome.clone().map(|()| self.state.clone()));
        }
    }

    fn finish_local_management(
        &mut self,
        outcome: Result<UlcpLocalManagementEventRecord, MobileRadioError>,
    ) {
        let Some(management) = self.local_management.take() else {
            return;
        };
        if management.dfu
            && outcome
                .as_ref()
                .is_ok_and(|event| event.status_code == Some(0))
        {
            self.effects.push(Effect::DidEnterDfu);
        }
        self.answers.push(management.reply, outcome);
    }

    /// End the wait for a release. `confirmed` is the radio saying it no
    /// longer holds this phone's key, which is announced.
    fn finish_host_release(&mut self, confirmed: bool) {
        let Some(release) = self.host_release.take() else {
            return;
        };
        if confirmed && let Some(key) = release.device_key {
            self.effects.push(Effect::HostReleased(key));
        }
        for waiter in release.waiters {
            self.answers.push(waiter, ());
        }
    }

    /// Release callers waiting on a control exchange the radio stopped
    /// answering. Timed out, not rejected: nobody knows whether the radio
    /// acted. Those queued behind it are failed with the session it ends.
    fn finish_stranded_operations(&mut self) {
        self.forget_exchange_answers();
        if self.running_refresh.is_some() || !self.refresh_waiters.is_empty() {
            self.finish_refresh(Err(MobileRadioError::TimedOut));
        }
        if let Some(reply) = self.configuration.take() {
            self.answers.push(reply, Err(MobileRadioError::TimedOut));
        }
        if let Some(reply) = self.device_table.take() {
            self.answers.push(reply, Err(MobileRadioError::TimedOut));
        }
        self.finish_local_management(Err(MobileRadioError::TimedOut));
    }

    /// The running exchange ends without its answers.
    fn forget_exchange_answers(&mut self) {
        self.exchange_transactions.clear();
        self.exchange_refusal = None;
        self.exchange_mismatch = false;
    }

    /// Fail the exchange running and every one queued: the radio will not
    /// answer them.
    fn finish_pending_operations(&mut self) {
        self.forget_exchange_answers();
        if self.running_refresh.is_some() || !self.refresh_waiters.is_empty() {
            self.finish_refresh(Err(MobileRadioError::RadioUnavailable));
        }
        if let Some(reply) = self.configuration.take() {
            self.answers
                .push(reply, Err(MobileRadioError::RadioUnavailable));
        }
        if let Some(reply) = self.device_table.take() {
            self.answers
                .push(reply, Err(MobileRadioError::RadioUnavailable));
        }
        self.finish_local_management(Err(MobileRadioError::RadioUnavailable));
        self.fail_queued_exchanges(&MobileRadioError::RadioUnavailable);
    }
}

/// A refusal, as the caller hears it.
fn rejected(error: &UlcpOperationErrorRecord) -> MobileRadioError {
    MobileRadioError::OperationRejected {
        operation: error.operation.clone(),
        status_code: error.status_code,
        status_name: error.status_name.clone(),
    }
}

/// A finished table edit's outcome for its caller. `ALREADY` and
/// `ITEM_NOT_FOUND` are successes: the radio holds, or lacks, the key as
/// asked.
///
/// A failed chained save leaves the edit live. On the phone's own radio
/// that is a success, and the state's `saved` reports persistence. An
/// administered radio is being set up to be left alone, and nothing else
/// saves it, so there the edit failed.
pub(crate) fn device_table_outcome(
    error: Option<&UlcpOperationErrorRecord>,
    administrative: bool,
) -> Option<MobileRadioError> {
    let error = error?;
    match error.kind {
        UlcpOperationFailureKind::AlreadyApplied | UlcpOperationFailureKind::ItemMissing => None,
        UlcpOperationFailureKind::SaveFailed if !administrative => None,
        UlcpOperationFailureKind::Capacity => Some(MobileRadioError::DeviceFull),
        UlcpOperationFailureKind::SaveFailed | UlcpOperationFailureKind::Rejected => {
            Some(MobileRadioError::OperationRejected {
                operation: error.operation.clone(),
                status_code: error.status_code,
                status_name: error.status_name.clone(),
            })
        }
    }
}
