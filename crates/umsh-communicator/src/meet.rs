//! Add peer's contact exchange (`app-meet.md`): the shared
//! [`umsh_node::meet::Meeting`], fed by the device node through
//! [`crate::task`], and what the interface reads of it.
//!
//! The interface shows one asker at a time and ends the exchange when an
//! ask of ours ends. The shared machine lets any number of devices ask at
//! once and keeps its session open when an ask ends; [`Meeting::state`]
//! offers the oldest asker as [`Exchange::Asked`], and an ask's end as
//! [`Exchange::Ended`] until Add peer opens again.

use core::cell::Cell;

use umsh_core::PublicKey;
use umsh_node::meet::{self, EndReason, Exchanged, MeetCommand};
use umsh_ux_communicator::model::{
    Exchange, ExchangeEnd, MeetState, Member, NearbyDevice, NearbyId, NodeEvent,
};

use crate::task::Command;

/// The contact exchange of the communicator's node.
pub struct Meeting {
    meeting: meet::Meeting<Member>,
    /// The asker last offered as [`Exchange::Asked`]: what an answer acts
    /// on.
    offered: Cell<Option<NearbyId>>,
    /// The ask end the holder has moved past, by `seq`.
    seen_end: Cell<Option<u32>>,
}

impl Meeting {
    pub const fn new() -> Self {
        Self {
            meeting: meet::Meeting::new(),
            offered: Cell::new(None),
            seen_end: Cell::new(None),
        }
    }

    /// This board's model id (`boards.json`), which its Hellos carry.
    pub fn set_model(&mut self, model: u16) {
        self.meeting.set_model(model);
    }

    /// Opens Add peer for an attempt under a key never used before. `own`
    /// is the device identity's key and `frame_ms` the longest frame's
    /// airtime at the radio's settings, when known.
    pub fn open(
        &mut self,
        now_ms: u64,
        own: PublicKey,
        frame_ms: Option<u32>,
        events: &mut dyn FnMut(NodeEvent),
    ) {
        self.forget_shown();
        self.meeting
            .open(now_ms, own, frame_ms, &mut changed(events));
    }

    /// The device node drew a session key, or could not.
    pub fn opened(
        &mut self,
        now_ms: u64,
        session: Option<(PublicKey, [u8; 32])>,
        events: &mut dyn FnMut(NodeEvent),
    ) -> Option<Exchanged> {
        self.meeting.opened(now_ms, session, &mut changed(events))
    }

    /// Leaves Add peer, backing out of any attempt in progress.
    pub fn close(&mut self, now_ms: u64, events: &mut dyn FnMut(NodeEvent)) {
        self.forget_shown();
        self.meeting.close(now_ms, &mut changed(events));
    }

    fn forget_shown(&self) {
        self.offered.set(None);
        self.seen_end.set(None);
    }

    /// Takes a Meet frame the device node received.
    pub fn hear(
        &mut self,
        now_ms: u64,
        from: PublicKey,
        broadcast: bool,
        rssi: Option<i16>,
        body: &[u8],
        events: &mut dyn FnMut(NodeEvent),
    ) -> Option<Exchanged> {
        self.meeting
            .hear(now_ms, from, broadcast, rssi, body, &mut changed(events))
    }

    /// Services the exchange's deadlines that have come.
    pub fn tick(&mut self, now_ms: u64, events: &mut dyn FnMut(NodeEvent)) -> Option<Exchanged> {
        self.meeting.tick(now_ms, &mut changed(events))
    }

    /// When [`Meeting::tick`] next has something to do.
    pub fn deadline(&self) -> Option<u64> {
        self.meeting.deadline()
    }

    pub fn ask(
        &mut self,
        now_ms: u64,
        device: NearbyId,
        events: &mut dyn FnMut(NodeEvent),
    ) -> bool {
        self.meeting.ask(now_ms, device, &mut changed(events))
    }

    /// Answers the asker [`Meeting::state`] offered: accepting asks it
    /// back, which begins the exchange; Not now declines it. Nothing once
    /// it no longer asks.
    pub fn answer(&mut self, now_ms: u64, accept: bool, events: &mut dyn FnMut(NodeEvent)) {
        let Some(device) = self.offered.get() else {
            return;
        };
        if !self.meeting.askers().any(|asker| asker == device) {
            return;
        }
        if accept {
            self.meeting.ask(now_ms, device, &mut changed(events));
        } else {
            self.meeting.decline(now_ms, device, &mut changed(events));
        }
    }

    /// Our holder found the codes the same: `identity` is the node
    /// identity payload to send.
    pub fn same(
        &mut self,
        now_ms: u64,
        identity: &[u8],
        events: &mut dyn FnMut(NodeEvent),
    ) -> Option<Exchanged> {
        self.meeting.same(now_ms, identity, &mut changed(events))
    }

    pub fn different(&mut self, now_ms: u64, events: &mut dyn FnMut(NodeEvent)) {
        self.meeting.different(now_ms, &mut changed(events));
    }

    pub fn cancel(&mut self, now_ms: u64, events: &mut dyn FnMut(NodeEvent)) {
        self.meeting.cancel(now_ms, &mut changed(events));
    }

    /// Whether an attempt is comparing codes, for Same to send into.
    pub fn comparing(&self) -> bool {
        self.meeting.comparing()
    }

    /// Who the other device turned out to be, as the chats know them now.
    pub fn exchanged_with(&mut self, member: Member, events: &mut dyn FnMut(NodeEvent)) {
        self.meeting.exchanged_with(member, &mut changed(events));
    }

    /// What the device node is asked to do next for the exchange.
    pub fn command(&mut self) -> Option<Command> {
        Some(match self.meeting.command()? {
            MeetCommand::Open => Command::OpenMeet,
            MeetCommand::Send { to, frame, last } => Command::SendMeet { to, frame, last },
            MeetCommand::Close => Command::CloseMeet,
        })
    }

    /// Whether the device node has been asked something it has yet to take.
    pub fn has_commands(&self) -> bool {
        self.meeting.has_commands()
    }

    /// What Add peer shows, read into `state`.
    pub fn state(&self, state: &mut MeetState) {
        *state = MeetState::new();
        if !self.meeting.is_open() {
            return;
        }
        state.own_color = self.meeting.own_color();
        state.with = self.meeting.with().map(device);
        for nearby in self.meeting.devices() {
            if state.devices.push(device(nearby)).is_err() {
                break;
            }
        }
        let exchange = self.meeting.exchange();
        let ask_end = self.meeting.last_ask_end();
        if !matches!(exchange, meet::Exchange::Idle) {
            // A later step: whatever ask ended before is behind the holder.
            self.seen_end.set(ask_end.map(|end| end.seq));
        }
        let unseen_end = ask_end.filter(|end| self.seen_end.get() != Some(end.seq));
        let asker = self
            .meeting
            .askers()
            .next()
            .and_then(|id| self.meeting.devices().find(|nearby| nearby.id == id));
        self.offered.set(None);
        state.exchange = match exchange {
            meet::Exchange::Closed => Exchange::Closed,
            meet::Exchange::Opening => Exchange::Opening,
            meet::Exchange::Idle => match (unseen_end, asker) {
                (Some(end), _) => {
                    state.with = Some(device(end.device));
                    Exchange::Ended(ending(end.reason))
                }
                (None, Some(asker)) => {
                    self.offered.set(Some(asker.id));
                    state.with = Some(device(asker));
                    Exchange::Asked(device(asker))
                }
                (None, None) => Exchange::Idle,
            },
            meet::Exchange::Asking(with) => Exchange::Asking(device(with)),
            meet::Exchange::Accepted(with) => Exchange::Accepted(device(with)),
            meet::Exchange::Comparing { with, code, sent } => Exchange::Comparing {
                with: device(with),
                code,
                sent,
            },
            meet::Exchange::Ended(reason) => Exchange::Ended(ending(reason)),
            meet::Exchange::Exchanged(member) => Exchange::Exchanged(member),
        };
    }
}

impl Default for Meeting {
    fn default() -> Self {
        Self::new()
    }
}

/// The shared machine's change, as the interface hears of it.
fn changed(events: &mut dyn FnMut(NodeEvent)) -> impl FnMut() + '_ {
    move || events(NodeEvent::MeetChanged)
}

const fn device(nearby: meet::Nearby) -> NearbyDevice {
    NearbyDevice {
        id: nearby.id,
        model: nearby.model,
        color: nearby.color,
        nearness: nearby.nearness,
    }
}

const fn ending(reason: EndReason) -> ExchangeEnd {
    match reason {
        EndReason::NotNow => ExchangeEnd::NotNow,
        EndReason::Busy => ExchangeEnd::Busy,
        EndReason::Different => ExchangeEnd::Different,
        EndReason::Left => ExchangeEnd::Left,
        EndReason::TimedOut => ExchangeEnd::TimedOut,
        EndReason::Failed | EndReason::Unknown(_) => ExchangeEnd::Failed,
    }
}
