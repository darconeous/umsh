#[cfg(feature = "software-crypto")]
use alloc::vec::Vec;
#[cfg(feature = "software-crypto")]
use core::cell::RefCell;

use umsh_core::GroupKey;
#[cfg(feature = "software-crypto")]
use umsh_core::PayloadType;
#[cfg(feature = "software-crypto")]
use umsh_core::PublicKey;
#[cfg(feature = "software-crypto")]
use umsh_crypto::{NodeIdentity, software::SoftwareIdentity};
#[cfg(feature = "software-crypto")]
use umsh_mac::{LocalIdentityId, PeerHolder, SendOptions, SendReceipt};
#[cfg(feature = "software-crypto")]
use zeroize::Zeroize;

#[cfg(feature = "software-crypto")]
use crate::{
    MacCommand, SendToken,
    mac::MacBackend,
    mac_command,
    node::{LocalNodeState, NodeError, PfsEndReason, PfsPhase, PfsView, RetiredPfsView},
};

/// How many sessions with forward secrecy a node holds at once unless
/// told otherwise ([`LocalNode::set_max_pfs_sessions`]). Each takes an
/// identity slot in the MAC, beside the node's own.
///
/// [`LocalNode::set_max_pfs_sessions`]: crate::LocalNode::set_max_pfs_sessions
#[cfg(feature = "software-crypto")]
pub const DEFAULT_MAX_PFS_SESSIONS: usize = 4;

/// How many retired sessions are kept, apart from live ones. A retired
/// session holds no keys, only the addresses its peer still sends under,
/// and giving one up early leaves that peer sending into silence until it
/// would have ended, so there is room for many more than there are live
/// sessions.
#[cfg(feature = "software-crypto")]
const MAX_RETIRED_PFS_SESSIONS: usize = umsh_mac::DEFAULT_RETIRED;

/// The MIC size of every frame sent under a PFS session, whatever the
/// sender's options ask for.
///
/// The session's keys are erased within [`MAX_PFS_SESSION_MINUTES`], so a
/// 2^-32 forgery chance per attempt is enough. The handshake and End PFS Session go under the
/// long-term keys and keep the MIC the caller chose.
#[cfg(feature = "software-crypto")]
pub const PFS_MIC_SIZE: umsh_core::MicSize = umsh_core::MicSize::Mic4;

/// How long a sent PFS request waits for a response before it is abandoned and
/// reported as a [`PfsFailure::Timeout`](crate::PfsFailure::Timeout). A
/// `Requested` session holds no MAC resources (the ephemeral identity is only
/// registered once a response arrives), so timing one out just drops the entry.
#[cfg(feature = "software-crypto")]
const PFS_REQUEST_TIMEOUT_MS: u64 = 30_000;

/// How often one peer may open a session here: a further request inside
/// this window is refused, unless it repeats the one already answered or
/// this node ended that session itself.
#[cfg(feature = "software-crypto")]
const PFS_REQUEST_INTERVAL_MS: u64 = 60_000;

/// How many peers' latest requests are remembered for
/// [`PFS_REQUEST_INTERVAL_MS`].
#[cfg(feature = "software-crypto")]
const MAX_RECENT_REQUESTERS: usize = 16;

/// How many acknowledged sends in a row under a session may go undelivered
/// before the session is ended.
///
/// Each undelivered send has already spent the MAC's whole retry budget, so
/// one is several transmissions unanswered. One or two in a row are what a
/// fade or a busy channel produces; a third, with nothing heard under the
/// session in between, is far likelier a peer that no longer holds it. Ending
/// it costs little: traffic goes on under the long-term keys, and a new
/// request opens a fresh session.
#[cfg(feature = "software-crypto")]
pub(crate) const PFS_MAX_UNDELIVERED_SENDS: u8 = 3;

/// The longest PFS session this node agrees to, in minutes.
///
/// A responder answers a longer request with this, and either side reads a
/// duration of 0—which no node may send—as this rather than as a session
/// that never ends. Forward secrecy holds only once the ephemeral keys are
/// erased, so every session has an end.
#[cfg(feature = "software-crypto")]
pub(crate) const MAX_PFS_SESSION_MINUTES: u16 = 24 * 60;

/// The lifetime a session with forward secrecy is asked for with, in
/// minutes, when nothing narrower applies.
#[cfg(feature = "software-crypto")]
pub const DEFAULT_PFS_SESSION_MINUTES: u16 = 4 * 60;

/// The lifetime this node holds a session to, given the duration a request
/// or response named.
#[cfg(feature = "software-crypto")]
pub(crate) fn session_minutes(duration_minutes: u16) -> u16 {
    match duration_minutes {
        0 => MAX_PFS_SESSION_MINUTES,
        minutes => minutes.min(MAX_PFS_SESSION_MINUTES),
    }
}

#[cfg(feature = "software-crypto")]
/// Lifecycle state for a PFS session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PfsState {
    /// Session requested but not fully activated.
    Requested,
    /// This node answered the peer's request. The session's identity is
    /// registered, so it hears the peer under the session, but nothing is
    /// sent under it until the peer's first frame there shows the response
    /// arrived.
    Answered,
    /// Session active and mapped to an ephemeral MAC identity.
    Active,
}

#[cfg(feature = "software-crypto")]
impl PfsState {
    /// Whether the session's identity is registered with the MAC: it has
    /// both halves, and frames under it can be heard.
    pub(crate) fn has_keys(self) -> bool {
        self != Self::Requested
    }
}

/// Whether frame counter `counter` comes after `earlier`, as counters
/// compare (modulo 2^32). An unknown counter comes after nothing.
#[cfg(feature = "software-crypto")]
fn counter_after(counter: Option<u32>, earlier: Option<u32>) -> bool {
    match (counter, earlier) {
        (Some(counter), Some(earlier)) => {
            (1..=i32::MAX as u32).contains(&counter.wrapping_sub(earlier))
        }
        _ => false,
    }
}

#[cfg(feature = "software-crypto")]
/// One tracked PFS session.
pub(crate) struct PfsSession {
    /// Peer long-term identity.
    pub peer_long_term: PublicKey,
    /// Local ephemeral MAC identity.
    pub local_ephemeral_id: LocalIdentityId,
    /// Local ephemeral public key: the address the peer sends to while the
    /// session is active.
    pub local_ephemeral: PublicKey,
    /// Peer ephemeral public key.
    pub peer_ephemeral: PublicKey,
    /// Absolute expiry time in milliseconds.
    ///
    /// While the session is still [`Requested`](PfsState::Requested), this is a
    /// provisional value computed at request time and replaced when the session
    /// becomes active.
    pub expires_ms: u64,
    /// Session lifecycle state.
    pub state: PfsState,
    /// Deadline by which a [`Requested`](PfsState::Requested) session must
    /// receive its response, after which it is abandoned. Unused once `Active`.
    pub request_deadline_ms: u64,
    /// The lifetime this node accepted, when it answered the peer's request:
    /// what a repeat of that request is answered with again.
    answered_minutes: Option<u16>,
    /// The frame counter of the peer's half of the handshake: the request
    /// this node answered, or the response it accepted. An End under the
    /// long-term keys ends the session only if it comes after this.
    handshake_counter: Option<u32>,
    /// Acknowledged sends under the session that went undelivered since
    /// the last one delivered or the last frame heard under it.
    undelivered: u8,
    /// The latest response this node sent to open the session, while it
    /// waits for the peer to confirm it: that response's acknowledgment
    /// does.
    response: Option<SendToken>,
    pending_local: Option<SoftwareIdentity>,
}

#[cfg(feature = "software-crypto")]
impl core::fmt::Debug for PfsSession {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PfsSession")
            .field("peer_long_term", &self.peer_long_term)
            .field("local_ephemeral_id", &self.local_ephemeral_id)
            .field("local_ephemeral", &self.local_ephemeral)
            .field("peer_ephemeral", &self.peer_ephemeral)
            .field("expires_ms", &self.expires_ms)
            .field("state", &self.state)
            .field("request_deadline_ms", &self.request_deadline_ms)
            .field("answered_minutes", &self.answered_minutes)
            .field("handshake_counter", &self.handshake_counter)
            .field("undelivered", &self.undelivered)
            .field("response", &self.response)
            .finish()
    }
}

#[cfg(feature = "software-crypto")]
impl PfsSession {
    /// Take the peer's word that it holds this session. Returns the peer
    /// when that establishes a session this node answered.
    fn confirm(&mut self) -> Option<PublicKey> {
        self.response = None;
        if self.state != PfsState::Answered {
            return None;
        }
        self.state = PfsState::Active;
        Some(self.peer_long_term)
    }
}

/// The public half of a session with forward secrecy: what a node keeps of
/// it in durable storage so that, after a reboot loses the session's private
/// key, it still recognizes traffic the peer goes on sending under it and can
/// end the session (security.md, Retired Sessions).
///
/// Every field is public. Nothing here can open the session's traffic.
#[cfg(feature = "software-crypto")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PfsSessionRecord {
    /// The peer's long-term address.
    pub peer: PublicKey,
    /// The address this node answered to during the session.
    pub local_ephemeral: PublicKey,
    /// The address the peer sent from during the session.
    pub peer_ephemeral: PublicKey,
    /// When the session ends, in seconds since the Unix epoch, if the
    /// node knew the time when the record was taken.
    pub expires_at: Option<u32>,
    /// What was left of the session, in seconds, when the record was taken.
    /// Counted from any later moment, this is never short of what is left.
    pub lifetime_s: u32,
}

#[cfg(feature = "software-crypto")]
impl PfsSessionRecord {
    /// Length of one record's encoding.
    pub const ENCODED_LEN: usize = 1 + 3 * 32 + 4 + 4;
    const VERSION: u8 = 1;

    /// Encode as a version byte, the three keys, then `expires_at` (0 when
    /// unknown) and `lifetime_s`, big-endian.
    pub fn encode(&self) -> [u8; Self::ENCODED_LEN] {
        let mut out = [0u8; Self::ENCODED_LEN];
        out[0] = Self::VERSION;
        out[1..33].copy_from_slice(&self.peer.0);
        out[33..65].copy_from_slice(&self.local_ephemeral.0);
        out[65..97].copy_from_slice(&self.peer_ephemeral.0);
        out[97..101].copy_from_slice(&self.expires_at.unwrap_or(0).to_be_bytes());
        out[101..105].copy_from_slice(&self.lifetime_s.to_be_bytes());
        out
    }

    /// Decode one record, or `None` for anything that is not one.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let bytes: &[u8; Self::ENCODED_LEN] = bytes.try_into().ok()?;
        if bytes[0] != Self::VERSION {
            return None;
        }
        let key = |at: usize| {
            let mut key = [0u8; 32];
            key.copy_from_slice(&bytes[at..at + 32]);
            PublicKey(key)
        };
        let word = |at: usize| {
            u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
        };
        Some(Self {
            peer: key(1),
            local_ephemeral: key(33),
            peer_ephemeral: key(65),
            expires_at: Some(word(97)).filter(|at| *at != 0),
            lifetime_s: word(101),
        })
    }

    /// Encode `records` one after another.
    pub fn encode_all(records: &[Self]) -> Vec<u8> {
        let mut out = Vec::with_capacity(records.len() * Self::ENCODED_LEN);
        for record in records {
            out.extend_from_slice(&record.encode());
        }
        out
    }

    /// Decode what [`Self::encode_all`] wrote, skipping any record that
    /// does not decode.
    pub fn decode_all(bytes: &[u8]) -> Vec<Self> {
        let (records, _) = bytes.as_chunks::<{ Self::ENCODED_LEN }>();
        records
            .iter()
            .filter_map(|record| Self::decode(record))
            .collect()
    }

    /// What is left of the session at `now_unix`, in milliseconds. Without
    /// both times, the session is held to the whole of `lifetime_s`; and it
    /// is never held past that, whatever the clock says.
    pub fn remaining_ms(&self, now_unix: Option<u32>) -> u64 {
        let lifetime_s = match (self.expires_at, now_unix) {
            (Some(expires_at), Some(now)) => expires_at.saturating_sub(now).min(self.lifetime_s),
            _ => self.lifetime_s,
        };
        u64::from(lifetime_s) * 1000
    }

    /// The record of a session ending at `expires_ms`, or `None` once it
    /// has ended.
    fn of(
        peer: PublicKey,
        local_ephemeral: PublicKey,
        peer_ephemeral: PublicKey,
        expires_ms: u64,
        now_ms: u64,
        now_unix: Option<u32>,
    ) -> Option<Self> {
        let remaining_ms = expires_ms.checked_sub(now_ms).filter(|ms| *ms > 0)?;
        let lifetime_s = u32::try_from(remaining_ms.div_ceil(1000)).unwrap_or(u32::MAX);
        Some(Self {
            peer,
            local_ephemeral,
            peer_ephemeral,
            expires_at: now_unix.map(|now| now.saturating_add(lifetime_s)),
            lifetime_s,
        })
    }
}

/// What [`PfsSessionManager::retire`] did.
#[cfg(feature = "software-crypto")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Retirement {
    /// Retired, giving up the retired session under `evicted`, if any: its
    /// address and its peer.
    Retired {
        evicted: Option<(PublicKey, PublicKey)>,
    },
    /// Not retired: a session with its peer is already known, or every
    /// retired session kept ends later.
    Refused,
}

/// How far ending a retired session with its peer has got.
#[cfg(feature = "software-crypto")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Closing {
    /// Nothing sent, or what was sent went unanswered.
    Idle,
    /// The End PFS Session is being queued.
    Sending,
    /// Sent, waiting for the peer's acknowledgment.
    AwaitingAck(SendToken),
    /// Acknowledged: the session has ended at both ends.
    Closed,
}

/// A session this node can no longer use, kept until it would have ended so
/// that the peer's traffic under it is recognized: one lost to a reboot (see
/// [`PfsSessionRecord`]), or one this node ended whose peer has not yet
/// acknowledged the End.
#[cfg(feature = "software-crypto")]
#[derive(Debug)]
pub(crate) struct RetiredPfsSession {
    peer_long_term: PublicKey,
    local_ephemeral: PublicKey,
    peer_ephemeral: PublicKey,
    expires_ms: u64,
    closing: Closing,
}

#[cfg(feature = "software-crypto")]
/// Fixed-capacity manager for endpoint-level PFS sessions.
///
/// The table itself is synchronous. The operations that need the MAC are the
/// free functions below, over the cell that holds it: a MAC await can last a
/// whole transmission, and the pump needs [`LocalNodeState`] to dispatch what
/// that transmission produced, so they borrow the cell only between awaits.
/// A session is in the table from before its first send to the end of its
/// life, so whatever runs during those awaits sees it, and an operation
/// finds at its next step whether it was ended or replaced in the meantime.
pub(crate) struct PfsSessionManager {
    sessions: Vec<PfsSession>,
    /// Sessions lost to a reboot or ended here and not yet acknowledged,
    /// up to [`MAX_RETIRED_PFS_SESSIONS`].
    retired: Vec<RetiredPfsSession>,
    max_sessions: usize,
    /// Requests and responses refused because the ephemeral key they named
    /// is already an address this node knows.
    refused_ephemeral_keys: u32,
    /// Requests refused because the requester is not a contact.
    refused_requesters: u32,
    /// Requests refused for coming too soon after the same peer's last.
    rate_limited_requests: u32,
    /// Requests refused because they crossed this node's own request to
    /// the same peer, and its own won.
    crossed_requests: u32,
    /// Responses this node no longer wanted, answered with an End.
    unwanted_responses: u32,
    /// Ends ignored because the session held with their sender began after
    /// them, or still waits for its response.
    stale_ends: u32,
    /// Sessions ended because sends under them went undelivered.
    undelivered_sessions: u32,
    /// Retired sessions given up for want of room: each leaves its peer
    /// sending under it, unanswered, until it would have ended.
    evicted_retired: u32,
    /// The peers whose requests this node answered within
    /// [`PFS_REQUEST_INTERVAL_MS`], and when, oldest first.
    recent_requests: Vec<(PublicKey, u64)>,
    /// Set whenever what [`Self::records`] would return changes, until
    /// [`Self::take_records_changed`] reports it.
    records_changed: bool,
}

#[cfg(feature = "software-crypto")]
impl Default for PfsSessionManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "software-crypto")]
impl PfsSessionManager {
    /// Create an empty session manager.
    pub(crate) fn new() -> Self {
        Self {
            sessions: Vec::new(),
            retired: Vec::new(),
            max_sessions: DEFAULT_MAX_PFS_SESSIONS,
            refused_ephemeral_keys: 0,
            refused_requesters: 0,
            rate_limited_requests: 0,
            crossed_requests: 0,
            unwanted_responses: 0,
            stale_ends: 0,
            undelivered_sessions: 0,
            evicted_retired: 0,
            recent_requests: Vec::new(),
            records_changed: false,
        }
    }

    /// The record of every session holding keys and every retired one, as of
    /// `now_ms` on the MAC clock and `now_unix` on the wall clock.
    pub(crate) fn records(&self, now_ms: u64, now_unix: Option<u32>) -> Vec<PfsSessionRecord> {
        let active = self
            .sessions
            .iter()
            .filter(|session| session.state.has_keys())
            .map(|session| {
                (
                    session.peer_long_term,
                    session.local_ephemeral,
                    session.peer_ephemeral,
                    session.expires_ms,
                )
            });
        let retired = self.retired.iter().map(|retired| {
            (
                retired.peer_long_term,
                retired.local_ephemeral,
                retired.peer_ephemeral,
                retired.expires_ms,
            )
        });
        active
            .chain(retired)
            .filter_map(|(peer, local, peer_ephemeral, expires_ms)| {
                PfsSessionRecord::of(peer, local, peer_ephemeral, expires_ms, now_ms, now_unix)
            })
            .collect()
    }

    /// Whether the records changed since this was last asked.
    pub(crate) fn take_records_changed(&mut self) -> bool {
        core::mem::take(&mut self.records_changed)
    }

    /// Note that `session` left the table.
    fn note_removed(&mut self, session: &PfsSession) {
        if session.state.has_keys() {
            self.records_changed = true;
        }
    }

    /// Retire the session with `peer` under `local_ephemeral` and
    /// `peer_ephemeral`, ending at `expires_ms`, unless a session with
    /// `peer` is already known.
    ///
    /// A full table gives up the retired session that ends soonest, this
    /// one included: its peer stops sending under it soonest anyway.
    /// Returns what was evicted for it, whose address the MAC should stop
    /// watching.
    fn retire(
        &mut self,
        peer: PublicKey,
        local_ephemeral: PublicKey,
        peer_ephemeral: PublicKey,
        expires_ms: u64,
    ) -> Retirement {
        let known = self
            .sessions
            .iter()
            .any(|session| session.peer_long_term == peer)
            || self
                .retired
                .iter()
                .any(|retired| retired.peer_long_term == peer);
        if known {
            return Retirement::Refused;
        }
        let mut evicted = None;
        if self.retired.len() >= MAX_RETIRED_PFS_SESSIONS {
            let soonest = self
                .retired
                .iter()
                .enumerate()
                .min_by_key(|(_, retired)| retired.expires_ms)
                .map(|(index, retired)| (index, retired.expires_ms));
            match soonest {
                Some((index, soonest_ms)) if soonest_ms < expires_ms => {
                    let gone = self.retired.swap_remove(index);
                    evicted = Some((gone.local_ephemeral, gone.peer_long_term));
                    self.evicted_retired = self.evicted_retired.saturating_add(1);
                }
                _ => {
                    self.evicted_retired = self.evicted_retired.saturating_add(1);
                    return Retirement::Refused;
                }
            }
        }
        self.retired.push(RetiredPfsSession {
            peer_long_term: peer,
            local_ephemeral,
            peer_ephemeral,
            expires_ms,
            closing: Closing::Idle,
        });
        self.records_changed = true;
        Retirement::Retired { evicted }
    }

    /// Remove the retired session with `peer`, returning its local address.
    fn take_retired_peer(&mut self, peer: &PublicKey) -> Option<PublicKey> {
        let index = self
            .retired
            .iter()
            .position(|retired| retired.peer_long_term == *peer)?;
        self.records_changed = true;
        Some(self.retired.swap_remove(index).local_ephemeral)
    }

    /// Remove one retired session that has ended, returning its local
    /// address and peer, and whether it ended by the peer acknowledging
    /// its close.
    fn take_finished_retired(&mut self, now_ms: u64) -> Option<(PublicKey, PublicKey, bool)> {
        let index = self.retired.iter().position(|retired| {
            retired.closing == Closing::Closed || retired.expires_ms <= now_ms
        })?;
        self.records_changed = true;
        let retired = self.retired.swap_remove(index);
        Some((
            retired.local_ephemeral,
            retired.peer_long_term,
            retired.closing == Closing::Closed,
        ))
    }

    /// Begin closing the retired session under `address`, returning its
    /// peer, unless a close is already under way or done.
    ///
    /// Nor while this node's own request to that peer waits: an End sent
    /// now would end the session that request opens, once answered.
    fn begin_close(&mut self, address: &PublicKey) -> Option<PublicKey> {
        let index = self
            .retired
            .iter()
            .position(|retired| retired.local_ephemeral == *address)?;
        let peer = self.retired[index].peer_long_term;
        if self.retired[index].closing != Closing::Idle || self.is_pending(&peer) {
            return None;
        }
        self.retired[index].closing = Closing::Sending;
        Some(peer)
    }

    /// The local address of the retired session with `peer`, if any.
    fn retired_address(&self, peer: &PublicKey) -> Option<PublicKey> {
        self.retired
            .iter()
            .find(|retired| retired.peer_long_term == *peer)
            .map(|retired| retired.local_ephemeral)
    }

    /// Record what became of queueing the close for `address`: `Some`
    /// waits for that send's acknowledgment, `None` counts it closed, and
    /// a failure (`sent == false`) leaves it to be tried again.
    fn close_queued(&mut self, address: &PublicKey, sent: bool, token: Option<SendToken>) {
        let Some(retired) = self
            .retired
            .iter_mut()
            .find(|retired| retired.local_ephemeral == *address)
        else {
            return;
        };
        if retired.closing != Closing::Sending {
            return;
        }
        retired.closing = match (sent, token) {
            (false, _) => Closing::Idle,
            (true, Some(token)) => Closing::AwaitingAck(token),
            (true, None) => Closing::Closed,
        };
    }

    /// Settle the close sent as `token`: acknowledged, or not, in which
    /// case the next stale frame tries again. Reports whether `token` was
    /// one.
    pub(crate) fn close_settled(&mut self, token: SendToken, acked: bool) -> bool {
        let Some(retired) = self
            .retired
            .iter_mut()
            .find(|retired| retired.closing == Closing::AwaitingAck(token))
        else {
            return false;
        };
        retired.closing = if acked {
            Closing::Closed
        } else {
            Closing::Idle
        };
        true
    }

    /// Hold at most `sessions` at once.
    pub(crate) fn set_max_sessions(&mut self, sessions: usize) {
        self.max_sessions = sessions;
    }

    /// Borrow the tracked sessions.
    pub(crate) fn sessions(&self) -> &[PfsSession] {
        &self.sessions
    }

    /// How many requests and responses were refused for naming an ephemeral
    /// key this node already knows.
    pub(crate) fn refused_ephemeral_keys(&self) -> u32 {
        self.refused_ephemeral_keys
    }

    fn note_refused_ephemeral_key(&mut self) {
        self.refused_ephemeral_keys = self.refused_ephemeral_keys.saturating_add(1);
    }

    /// How many requests were refused for coming from a peer that is not a
    /// contact.
    pub(crate) fn refused_requesters(&self) -> u32 {
        self.refused_requesters
    }

    fn note_unwanted_response(&mut self) {
        self.unwanted_responses = self.unwanted_responses.saturating_add(1);
    }

    fn note_refused_requester(&mut self) {
        self.refused_requesters = self.refused_requesters.saturating_add(1);
    }

    /// How many requests were refused for coming too soon after the same
    /// peer's last.
    pub(crate) fn rate_limited_requests(&self) -> u32 {
        self.rate_limited_requests
    }

    /// How many requests were refused because they crossed this node's own
    /// request to the same peer, and its own won.
    pub(crate) fn crossed_requests(&self) -> u32 {
        self.crossed_requests
    }

    /// How many responses this node no longer wanted and answered with an
    /// End.
    pub(crate) fn unwanted_responses(&self) -> u32 {
        self.unwanted_responses
    }

    /// How many Ends were ignored because the session held with their
    /// sender began after them, or still waits for its response.
    pub(crate) fn stale_ends(&self) -> u32 {
        self.stale_ends
    }

    /// How many sessions were ended because sends under them went
    /// undelivered.
    pub(crate) fn undelivered_sessions(&self) -> u32 {
        self.undelivered_sessions
    }

    /// How many retired sessions were given up for want of room.
    pub(crate) fn evicted_retired(&self) -> u32 {
        self.evicted_retired
    }

    /// Whether a request from `peer` naming `peer_ephemeral` crosses this
    /// node's own request to them and loses, counting it when it does.
    ///
    /// When two peers ask each other at once, the request under the lower
    /// ephemeral key, compared as a big-endian unsigned integer, stands:
    /// its sender ignores the other, and the other's sender answers it.
    fn crossed_and_lost(&mut self, peer: &PublicKey, peer_ephemeral: &PublicKey) -> bool {
        let lost = self.sessions.iter().any(|session| {
            session.peer_long_term == *peer
                && session.state == PfsState::Requested
                && session.answered_minutes.is_none()
                && session.local_ephemeral.0 < peer_ephemeral.0
        });
        if lost {
            self.crossed_requests = self.crossed_requests.saturating_add(1);
        }
        lost
    }

    /// Note a frame heard from `from` under the local identity `identity`.
    /// A frame from the peer's half of a session there shows the peer holds
    /// it. Returns the peer when that confirms a session this node
    /// answered, which is then established.
    pub(crate) fn note_session_frame(
        &mut self,
        identity: LocalIdentityId,
        from: &PublicKey,
    ) -> Option<PublicKey> {
        let session = self.sessions.iter_mut().find(|session| {
            session.state.has_keys()
                && session.local_ephemeral_id == identity
                && session.peer_ephemeral == *from
        })?;
        session.undelivered = 0;
        session.confirm()
    }

    /// Note the response that opens the session under `local_ephemeral`,
    /// sent as `token`.
    fn note_response(&mut self, local_ephemeral: &PublicKey, token: SendToken) {
        if let Some(session) = self
            .sessions
            .iter_mut()
            .find(|session| session.local_ephemeral == *local_ephemeral)
        {
            session.response = Some(token);
        }
    }

    /// Note the acknowledgment of the send `token`. Returns the peer when
    /// it acknowledges the response to a session this node answered, which
    /// the peer then holds too, and which is then established.
    pub(crate) fn note_response_acked(&mut self, token: SendToken) -> Option<PublicKey> {
        self.sessions
            .iter_mut()
            .find(|session| session.response == Some(token))?
            .confirm()
    }

    /// Note that a send under the local identity `identity` was delivered.
    pub(crate) fn note_session_delivered(&mut self, identity: LocalIdentityId) {
        if let Some(session) = self.active_under(identity) {
            session.undelivered = 0;
        }
    }

    /// Note that a send under the local identity `identity` went
    /// undelivered. Returns the session's local key once
    /// [`PFS_MAX_UNDELIVERED_SENDS`] have gone so in a row.
    pub(crate) fn note_session_undelivered(
        &mut self,
        identity: LocalIdentityId,
    ) -> Option<PublicKey> {
        let session = self.active_under(identity)?;
        session.undelivered = session.undelivered.saturating_add(1);
        (session.undelivered == PFS_MAX_UNDELIVERED_SENDS).then_some(session.local_ephemeral)
    }

    fn active_under(&mut self, identity: LocalIdentityId) -> Option<&mut PfsSession> {
        self.sessions.iter_mut().find(|session| {
            session.state == PfsState::Active && session.local_ephemeral_id == identity
        })
    }

    /// Remove the session under `local_ephemeral` if its sends are still
    /// going undelivered.
    fn take_undelivered(&mut self, local_ephemeral: &PublicKey) -> Option<PfsSession> {
        let index = self.sessions.iter().position(|session| {
            session.local_ephemeral == *local_ephemeral
                && session.undelivered >= PFS_MAX_UNDELIVERED_SENDS
        })?;
        self.undelivered_sessions = self.undelivered_sessions.saturating_add(1);
        Some(self.sessions.swap_remove(index))
    }

    /// The local key of the session an End from `from` with frame counter
    /// `counter` ends, counting it when it is ignored as stale.
    ///
    /// An End under a session's own keys ends that session. One under the
    /// long-term keys ends the session held with its sender, but only if
    /// it comes after the sender's half of that session's handshake: an
    /// older End, delayed or replayed, was about a session before this one.
    /// A request still waiting for its response is never ended by one.
    fn end_target(&mut self, from: &PublicKey, counter: Option<u32>) -> Option<PublicKey> {
        if let Some(session) = self
            .sessions
            .iter()
            .find(|session| session.state.has_keys() && session.peer_ephemeral == *from)
        {
            return Some(session.local_ephemeral);
        }
        let session = self.status_of(from)?;
        if counter_after(counter, session.handshake_counter) {
            return Some(session.local_ephemeral);
        }
        self.stale_ends = self.stale_ends.saturating_add(1);
        None
    }

    /// Whether `peer` may open a session at `now_ms`, counting it when it
    /// may not: one opened in the last [`PFS_REQUEST_INTERVAL_MS`] stops it.
    fn admit_request(&mut self, peer: &PublicKey, now_ms: u64) -> bool {
        self.recent_requests
            .retain(|(_, at)| now_ms.saturating_sub(*at) < PFS_REQUEST_INTERVAL_MS);
        if self
            .recent_requests
            .iter()
            .any(|(requester, _)| requester == peer)
        {
            self.rate_limited_requests = self.rate_limited_requests.saturating_add(1);
            return false;
        }
        true
    }

    /// Close `peer`'s window early: this node ended the session itself, so
    /// asking again for one is no churn of the peer's making.
    pub(crate) fn reopen_requests(&mut self, peer: &PublicKey) {
        self.recent_requests
            .retain(|(requester, _)| requester != peer);
    }

    /// Start `peer`'s window: this node answered its request at `now_ms`.
    fn note_answered(&mut self, peer: &PublicKey, now_ms: u64) {
        if self.recent_requests.len() >= MAX_RECENT_REQUESTERS {
            self.recent_requests.remove(0);
        }
        self.recent_requests.push((*peer, now_ms));
    }

    /// The response this node sent to `peer`'s request naming
    /// `peer_ephemeral`, if that request opened a session that still stands:
    /// its local key and accepted lifetime.
    fn answer_to(
        &self,
        peer: &PublicKey,
        peer_ephemeral: &PublicKey,
        now_ms: u64,
    ) -> Option<(PublicKey, u16)> {
        let session = self.sessions.iter().find(|session| {
            session.peer_long_term == *peer
                && session.state.has_keys()
                && session.peer_ephemeral == *peer_ephemeral
                && session.expires_ms > now_ms
        })?;
        Some((session.local_ephemeral, session.answered_minutes?))
    }

    /// Whether this node's own request to `peer` is waiting for its
    /// response.
    fn is_pending(&self, peer: &PublicKey) -> bool {
        self.sessions.iter().any(|session| {
            session.peer_long_term == *peer
                && session.pending_local.is_some()
                && session.answered_minutes.is_none()
        })
    }

    /// Whether any session is held with `peer`, in whatever state.
    fn holds(&self, peer: &PublicKey) -> bool {
        self.sessions
            .iter()
            .any(|session| session.peer_long_term == *peer)
    }

    /// Return the active ephemeral route for `peer`, if any.
    pub(crate) fn active_route(
        &self,
        peer: &PublicKey,
        now_ms: u64,
    ) -> Option<(LocalIdentityId, PublicKey)> {
        self.sessions
            .iter()
            .find(|session| {
                session.peer_long_term == *peer
                    && session.state == PfsState::Active
                    && session.expires_ms > now_ms
            })
            .map(|session| (session.local_ephemeral_id, session.peer_ephemeral))
    }

    /// Put the [`Requested`](PfsState::Requested) `session` in the table in
    /// place of any request already waiting with the same peer. A session
    /// established with them stays usable beside it until this one is
    /// established in turn, so a peer counts against the table's capacity
    /// once, whatever it holds.
    fn install<M: MacBackend>(&mut self, session: PfsSession) -> Result<(), NodeError<M>> {
        let peer = session.peer_long_term;
        if let Some(waiting) = self.sessions.iter_mut().find(|existing| {
            existing.peer_long_term == peer && existing.state == PfsState::Requested
        }) {
            *waiting = session;
            return Ok(());
        }
        if !self.holds(&peer) && self.peer_count() >= self.max_sessions {
            return Err(NodeError::PfsSessionTableFull);
        }
        self.sessions.push(session);
        Ok(())
    }

    /// How many peers hold an entry in the table.
    fn peer_count(&self) -> usize {
        self.sessions
            .iter()
            .enumerate()
            .filter(|(index, session)| {
                !self.sessions[..*index]
                    .iter()
                    .any(|earlier| earlier.peer_long_term == session.peer_long_term)
            })
            .count()
    }

    /// Remove the session established with `peer`, if any, to make way for
    /// the one being established in its place.
    fn take_established(&mut self, peer: &PublicKey) -> Option<PfsSession> {
        let index = self
            .sessions
            .iter()
            .position(|session| session.peer_long_term == *peer && session.state.has_keys())?;
        let session = self.sessions.swap_remove(index);
        self.note_removed(&session);
        Some(session)
    }

    /// The session held with `peer` that best describes where things stand
    /// with them: the established one, while a request to replace it waits.
    pub(crate) fn status_of(&self, peer: &PublicKey) -> Option<&PfsSession> {
        self.sessions
            .iter()
            .filter(|session| session.peer_long_term == *peer)
            .max_by_key(|session| session.state.has_keys())
    }

    /// Where things stand with `peer` at `now_ms`.
    pub(crate) fn view(&self, peer: &PublicKey, now_ms: u64) -> PfsView {
        let phase = match self.status_of(peer) {
            None => PfsPhase::None,
            Some(session) => match (session.state, session.answered_minutes) {
                (PfsState::Requested, None) => PfsPhase::Requested,
                (PfsState::Requested | PfsState::Answered, Some(_)) => PfsPhase::Answered,
                // A session is answered only with the lifetime it accepted.
                (PfsState::Answered, None) => PfsPhase::Answered,
                (PfsState::Active, answered) => PfsPhase::Active {
                    remaining_ms: session.expires_ms.saturating_sub(now_ms),
                    requested_here: answered.is_none(),
                },
            },
        };
        let retired = self
            .retired
            .iter()
            .find(|retired| retired.peer_long_term == *peer)
            .map(|retired| RetiredPfsView {
                remaining_ms: retired.expires_ms.saturating_sub(now_ms),
            });
        PfsView { phase, retired }
    }

    /// [`Self::view`] for each peer with a session or a retired one.
    pub(crate) fn views(&self, now_ms: u64) -> Vec<(PublicKey, PfsView)> {
        let mut peers: Vec<PublicKey> = self
            .sessions
            .iter()
            .map(|session| session.peer_long_term)
            .chain(self.retired.iter().map(|retired| retired.peer_long_term))
            .collect();
        peers.sort_unstable_by_key(|peer| peer.0);
        peers.dedup();
        peers
            .into_iter()
            .map(|peer| (peer, self.view(&peer, now_ms)))
            .collect()
    }

    /// Remove a session held with `peer`, whether established or waiting.
    fn take_peer(&mut self, peer: &PublicKey) -> Option<PfsSession> {
        let index = self
            .sessions
            .iter()
            .position(|session| session.peer_long_term == *peer)?;
        let session = self.sessions.swap_remove(index);
        self.note_removed(&session);
        Some(session)
    }

    /// Remove the session under the local key `local_ephemeral`.
    fn take_local(&mut self, local_ephemeral: &PublicKey) -> Option<PfsSession> {
        let index = self
            .sessions
            .iter()
            .position(|session| session.local_ephemeral == *local_ephemeral)?;
        let session = self.sessions.swap_remove(index);
        self.note_removed(&session);
        Some(session)
    }

    /// Remove one session past its end.
    fn take_expired(&mut self, now_ms: u64) -> Option<PfsSession> {
        let index = self
            .sessions
            .iter()
            .position(|session| session.expires_ms <= now_ms)?;
        let session = self.sessions.swap_remove(index);
        self.note_removed(&session);
        Some(session)
    }

    /// Take the local identity of the session held with `peer` that is
    /// waiting to be activated, if any.
    fn take_pending(&mut self, peer: &PublicKey) -> Option<SoftwareIdentity> {
        self.sessions
            .iter_mut()
            .find(|session| session.peer_long_term == *peer && session.pending_local.is_some())?
            .pending_local
            .take()
    }

    /// Give the session under `active`'s local key both its halves: active
    /// if this node asked for it, or waiting for the peer to confirm it if
    /// this node answered. Fails if it is no longer in the table.
    fn activate(
        &mut self,
        peer_ephemeral: PublicKey,
        active: &ActivatedPfsIdentity,
        handshake_counter: Option<u32>,
    ) -> bool {
        let Some(session) = self
            .sessions
            .iter_mut()
            .find(|session| session.local_ephemeral == active.local_public)
        else {
            return false;
        };
        session.local_ephemeral_id = active.local_ephemeral_id;
        session.peer_ephemeral = peer_ephemeral;
        session.expires_ms = active.expires_ms;
        session.handshake_counter = handshake_counter;
        session.state = match session.answered_minutes {
            Some(_) => PfsState::Answered,
            None => PfsState::Active,
        };
        self.records_changed = true;
        true
    }

    /// The earliest moment a session ends or a request is abandoned.
    pub(crate) fn next_deadline_ms(&self) -> Option<u64> {
        let sessions = self.sessions.iter().map(|session| match session.state {
            PfsState::Requested => session.expires_ms.min(session.request_deadline_ms),
            PfsState::Answered | PfsState::Active => session.expires_ms,
        });
        // A retired session goes at the end of the lifetime it was held to.
        let retired = self.retired.iter().map(|retired| retired.expires_ms);
        sessions.chain(retired).min()
    }

    /// Drop any `Requested` sessions whose response deadline has passed and
    /// return their peers. These hold no MAC resources (no ephemeral identity
    /// is registered until a response arrives), so no `mac` cleanup is needed.
    pub(crate) fn expire_requests(&mut self, now_ms: u64) -> Vec<PublicKey> {
        let mut timed_out = Vec::new();
        let mut index = 0usize;
        while index < self.sessions.len() {
            let session = &self.sessions[index];
            if session.state == PfsState::Requested && session.request_deadline_ms <= now_ms {
                timed_out.push(self.sessions.swap_remove(index).peer_long_term);
            } else {
                index += 1;
            }
        }
        timed_out
    }
}

pub(crate) use crate::host::PfsCarriage as Carriage;

/// Initiate a new PFS session request.
#[cfg(feature = "software-crypto")]
pub(crate) async fn request_session<M: MacBackend>(
    state: &RefCell<LocalNodeState>,
    mac: &M,
    parent: LocalIdentityId,
    peer: &PublicKey,
    duration_minutes: u16,
    options: &SendOptions,
) -> Result<Option<SendReceipt>, NodeError<M>> {
    let duration_minutes = session_minutes(duration_minutes);
    let local_public = begin_session(state, mac, peer, duration_minutes, false, None).await?;
    let sent = send_pfs_command(
        mac,
        parent,
        peer,
        None,
        &MacCommand::PfsSessionRequest {
            ephemeral_key: local_public,
            duration_minutes,
        },
        options,
    )
    .await;
    if sent.is_err() {
        abandon(state, mac, &local_public).await;
    }
    sent
}

/// Accept an inbound PFS request, and report whether it was answered with a
/// session that stood when that was done. The session waits for the peer to
/// confirm it, by acknowledging the response or by its first frame under
/// it, before anything is sent there.
///
/// Only a contact may open a session, and once a minute at most. A request
/// that repeats the one that opened the standing session, under the same
/// ephemeral key, gets the same response again and opens nothing. No
/// response goes out for a request refused as coming from a stranger or too
/// soon, for one that crossed this node's own request and lost, for one
/// naming an ephemeral key this node already knows, or when the session was
/// ended while it was being set up.
#[cfg(feature = "software-crypto")]
#[allow(
    clippy::too_many_arguments,
    reason = "the parts of one inbound request"
)]
pub(crate) async fn accept_request<M: MacBackend>(
    state: &RefCell<LocalNodeState>,
    mac: &M,
    parent: LocalIdentityId,
    peer_long_term: PublicKey,
    peer_ephemeral: PublicKey,
    duration_minutes: u16,
    carriage: Carriage,
    options: &SendOptions,
) -> Result<bool, NodeError<M>> {
    // Refused before anything is set up, so a session already held with
    // this peer survives a request that could not replace it.
    if !mac.is_application_peer(&peer_long_term).await {
        state.borrow_mut().pfs.note_refused_requester();
        return Ok(false);
    }
    // This node's own request stands, and the peer answers it.
    if state
        .borrow_mut()
        .pfs
        .crossed_and_lost(&peer_long_term, &peer_ephemeral)
    {
        return Ok(false);
    }
    let now_ms = mac.now_ms().await;
    let answer = state
        .borrow()
        .pfs
        .answer_to(&peer_long_term, &peer_ephemeral, now_ms);
    if let Some((local_public, duration_minutes)) = answer {
        // The response was lost, or the peer asked again before it arrived.
        let sent = send_pfs_command(
            mac,
            parent,
            &peer_long_term,
            carriage.group,
            &MacCommand::PfsSessionResponse {
                ephemeral_key: local_public,
                duration_minutes,
            },
            options,
        )
        .await?;
        if let Some(receipt) = sent {
            state
                .borrow_mut()
                .pfs
                .note_response(&local_public, SendToken::new(parent, receipt));
        }
        return Ok(false);
    }
    if !state
        .borrow_mut()
        .pfs
        .admit_request(&peer_long_term, now_ms)
    {
        return Ok(false);
    }
    if !admit_peer_ephemeral(state, mac, parent, &peer_long_term, &peer_ephemeral).await {
        return Ok(false);
    }
    // The accepted lifetime is what the response carries, so both sides hold
    // the session to the same one.
    let duration_minutes = session_minutes(duration_minutes);
    begin_session(
        state,
        mac,
        &peer_long_term,
        duration_minutes,
        true,
        carriage.counter,
    )
    .await?;
    let Some(local_public) = establish(
        state,
        mac,
        parent,
        &peer_long_term,
        peer_ephemeral,
        duration_minutes,
        carriage.counter,
    )
    .await?
    else {
        return Ok(false);
    };
    let sent = send_pfs_command(
        mac,
        parent,
        &peer_long_term,
        carriage.group,
        &MacCommand::PfsSessionResponse {
            ephemeral_key: local_public,
            duration_minutes,
        },
        options,
    )
    .await;
    let sent = match sent {
        Ok(sent) => sent,
        Err(error) => {
            abandon(state, mac, &local_public).await;
            return Err(error);
        }
    };
    let mut state = state.borrow_mut();
    if let Some(receipt) = sent {
        state
            .pfs
            .note_response(&local_public, SendToken::new(parent, receipt));
    }
    state.pfs.note_answered(&peer_long_term, now_ms);
    Ok(true)
}

/// Accept an inbound PFS response for an existing request, and report whether
/// the session stood when that was done.
///
/// A response no request is waiting for—one that arrived after the request
/// was ended or timed out, or after the node rebooted—is answered with an
/// End when no session is held with the peer, so that the peer drops the
/// half it holds. With a session held, it is a repeat of the response that
/// opened it, or older than that, and is dropped. So is one naming an
/// ephemeral key this node already knows, and the request then waits out
/// its deadline.
#[cfg(feature = "software-crypto")]
#[allow(
    clippy::too_many_arguments,
    reason = "the parts of one inbound response"
)]
pub(crate) async fn accept_response<M: MacBackend>(
    state: &RefCell<LocalNodeState>,
    mac: &M,
    parent: LocalIdentityId,
    peer_long_term: PublicKey,
    peer_ephemeral: PublicKey,
    duration_minutes: u16,
    carriage: Carriage,
    options: &SendOptions,
) -> Result<bool, NodeError<M>> {
    if !state.borrow().pfs.is_pending(&peer_long_term) {
        let unwanted = !state.borrow().pfs.holds(&peer_long_term);
        if unwanted {
            state.borrow_mut().pfs.note_unwanted_response();
            // Best effort: the peer's half also ends with its lifetime.
            let _ = send_pfs_command(
                mac,
                parent,
                &peer_long_term,
                carriage.group,
                &MacCommand::EndPfsSession,
                options,
            )
            .await;
        }
        return Ok(false);
    }
    if !admit_peer_ephemeral(state, mac, parent, &peer_long_term, &peer_ephemeral).await {
        return Ok(false);
    }
    let established = establish(
        state,
        mac,
        parent,
        &peer_long_term,
        peer_ephemeral,
        session_minutes(duration_minutes),
        carriage.counter,
    )
    .await?;
    Ok(established.is_some())
}

/// Take an inbound End from `from`, and return the peer whose session it
/// ended, if any, and why. Which held session that is, if any, is
/// [`PfsSessionManager::end_target`]'s to judge. A session this node lost
/// to a reboot, and keeps only as a retired record, ends too: the peer's
/// End is what says it is over.
#[cfg(feature = "software-crypto")]
pub(crate) async fn accept_end<M: MacBackend>(
    state: &RefCell<LocalNodeState>,
    mac: &M,
    from: &PublicKey,
    carriage: Carriage,
) -> Option<(PublicKey, PfsEndReason)> {
    let session = {
        let mut state = state.borrow_mut();
        state
            .pfs
            .end_target(from, carriage.counter)
            .and_then(|target| state.pfs.take_local(&target))
    };
    if let Some(session) = session {
        let peer = session.peer_long_term;
        release(state, mac, session).await;
        return Some((peer, PfsEndReason::EndedByPeer));
    }
    let address = state.borrow_mut().pfs.take_retired_peer(from)?;
    forget_retired_session(mac, &address, from).await;
    Some((*from, PfsEndReason::Retired))
}

/// End the session held with `peer`, and any request waiting to replace
/// it, and optionally notify the peer.
///
/// A notified peer holds its half until the End reaches it, so the session
/// is retired, and closed as a retired one is: kept until the End is
/// acknowledged, and sent again when the peer's traffic under it arrives.
#[cfg(feature = "software-crypto")]
pub(crate) async fn end_session<M: MacBackend>(
    state: &RefCell<LocalNodeState>,
    mac: &M,
    parent: LocalIdentityId,
    peer: &PublicKey,
    notify_peer: bool,
    options: &SendOptions,
) -> Result<bool, NodeError<M>> {
    let mut taken = Vec::new();
    while let Some(session) = state.borrow_mut().pfs.take_peer(peer) {
        taken.push(session);
    }
    let held = !taken.is_empty();
    // The active session is the one the peer's traffic goes under.
    taken.sort_by_key(|session| session.state != PfsState::Active);
    let mut retired = None;
    for session in taken {
        if notify_peer && retired.is_none() {
            retired = release_and_retire(state, mac, parent, session).await;
        } else {
            release(state, mac, session).await;
        }
    }
    if held {
        state.borrow_mut().pfs.reopen_requests(peer);
        // A request ended while an earlier session waits retired: the End
        // closes that one.
        if notify_peer && retired.is_none() {
            retired = state.borrow().pfs.retired_address(peer);
        }
    } else {
        // A session lost to a reboot is closed as its traffic closes it:
        // kept until the peer acknowledges the End.
        let retired = state.borrow().pfs.retired_address(peer);
        let Some(address) = retired else {
            return Err(NodeError::PfsSessionMissing);
        };
        if notify_peer {
            close_retired(state, mac, parent, &address, options).await;
        }
        return Ok(true);
    }
    if let Some(address) = retired {
        close_retired(state, mac, parent, &address, options).await;
    } else if notify_peer {
        send_pfs_command(mac, parent, peer, None, &MacCommand::EndPfsSession, options).await?;
    }
    Ok(true)
}

/// End the session under `local_ephemeral`, if sends under it are still
/// going undelivered, and tell the peer. Returns the peer.
#[cfg(feature = "software-crypto")]
pub(crate) async fn end_undelivered<M: MacBackend>(
    state: &RefCell<LocalNodeState>,
    mac: &M,
    parent: LocalIdentityId,
    local_ephemeral: &PublicKey,
    options: &SendOptions,
) -> Option<PublicKey> {
    let session = state.borrow_mut().pfs.take_undelivered(local_ephemeral)?;
    let peer = session.peer_long_term;
    let retired = release_and_retire(state, mac, parent, session).await;
    state.borrow_mut().pfs.reopen_requests(&peer);
    // A peer that still holds its half hears the End under the long-term
    // keys, if the trouble was the session's alone; if it does not, its
    // next frame under the session asks again.
    match retired {
        Some(address) => close_retired(state, mac, parent, &address, options).await,
        None => {
            let _ = send_pfs_command(
                mac,
                parent,
                &peer,
                None,
                &MacCommand::EndPfsSession,
                options,
            )
            .await;
        }
    }
    Some(peer)
}

/// Expire any sessions whose deadlines have passed.
#[cfg(feature = "software-crypto")]
pub(crate) async fn expire_sessions<M: MacBackend>(
    state: &RefCell<LocalNodeState>,
    mac: &M,
    now_ms: u64,
) -> Result<Vec<PublicKey>, NodeError<M>> {
    let mut expired = Vec::new();
    loop {
        let Some(session) = state.borrow_mut().pfs.take_expired(now_ms) else {
            return Ok(expired);
        };
        expired.push(session.peer_long_term);
        release(state, mac, session).await;
    }
}

/// Retire the session with `peer` under `local_ephemeral` and
/// `peer_ephemeral`, until `expires_ms`, and have the MAC recognize its
/// traffic. Reports whether it was retired: not when a session with `peer`
/// is already known, every retired session kept ends later, or the MAC has
/// no room for it.
#[cfg(feature = "software-crypto")]
async fn retire<M: MacBackend>(
    state: &RefCell<LocalNodeState>,
    mac: &M,
    parent: LocalIdentityId,
    peer: PublicKey,
    local_ephemeral: PublicKey,
    peer_ephemeral: PublicKey,
    expires_ms: u64,
) -> bool {
    let retirement =
        state
            .borrow_mut()
            .pfs
            .retire(peer, local_ephemeral, peer_ephemeral, expires_ms);
    let Retirement::Retired { evicted } = retirement else {
        return false;
    };
    if let Some((address, evicted_peer)) = evicted {
        forget_retired_session(mac, &address, &evicted_peer).await;
    }
    // Held for the retired session's life, as for an active one's: the
    // peer still holding its half ends it by hint, and the End this node
    // sends goes to it.
    if mac.hold_peer(peer, PeerHolder::Session).await.is_err() {
        let _ = state.borrow_mut().pfs.take_retired_peer(&peer);
        return false;
    }
    if !mac
        .watch_retired_address(parent, local_ephemeral, peer_ephemeral)
        .await
    {
        let _ = state.borrow_mut().pfs.take_retired_peer(&peer);
        let _ = mac.release_peer(&peer, PeerHolder::Session).await;
        return false;
    }
    true
}

/// Stop answering to the address of a retired session with `peer` that
/// left the table, and give back its hold on the peer's key.
#[cfg(feature = "software-crypto")]
async fn forget_retired_session<M: MacBackend>(mac: &M, address: &PublicKey, peer: &PublicKey) {
    let _ = mac.forget_retired_address(address).await;
    let _ = mac.release_peer(peer, PeerHolder::Session).await;
}

/// Release `session`, which this node is ending, and retire it if it held
/// keys: its peer holds its half until the End reaches it, and goes on
/// sending under it. Returns the retired session's local address, to close
/// it from.
#[cfg(feature = "software-crypto")]
async fn release_and_retire<M: MacBackend>(
    state: &RefCell<LocalNodeState>,
    mac: &M,
    parent: LocalIdentityId,
    session: PfsSession,
) -> Option<PublicKey> {
    let keyed = session.state.has_keys().then_some((
        session.peer_long_term,
        session.local_ephemeral,
        session.peer_ephemeral,
        session.expires_ms,
    ));
    release(state, mac, session).await;
    let (peer, local_ephemeral, peer_ephemeral, expires_ms) = keyed?;
    retire(
        state,
        mac,
        parent,
        peer,
        local_ephemeral,
        peer_ephemeral,
        expires_ms,
    )
    .await
    .then_some(local_ephemeral)
}

/// Retire the sessions `records` describe: this node lost their keys, but
/// recognizes the traffic their peers go on sending under them. A record
/// with nothing left of its session, or with a peer a session is already
/// known with, is dropped, as is any past the table's capacity.
#[cfg(feature = "software-crypto")]
pub(crate) async fn restore_records<M: MacBackend>(
    state: &RefCell<LocalNodeState>,
    mac: &M,
    parent: LocalIdentityId,
    records: &[PfsSessionRecord],
    now_unix: Option<u32>,
) {
    let now_ms = mac.now_ms().await;
    for record in records {
        let remaining_ms = record.remaining_ms(now_unix);
        if remaining_ms == 0 {
            continue;
        }
        retire(
            state,
            mac,
            parent,
            record.peer,
            record.local_ephemeral,
            record.peer_ephemeral,
            now_ms.saturating_add(remaining_ms),
        )
        .await;
    }
    // Whatever was dropped is gone from the records too.
    let next = {
        let mut state = state.borrow_mut();
        state.pfs.records_changed = true;
        state.pfs.next_deadline_ms()
    };
    // A retired session has to lapse on a quiet radio too.
    if let Some(deadline_ms) = next {
        mac.wake_by(deadline_ms).await;
    }
}

/// Ask the peer of the retired session under `address` to end it, unless
/// that is already under way.
#[cfg(feature = "software-crypto")]
pub(crate) async fn close_retired<M: MacBackend>(
    state: &RefCell<LocalNodeState>,
    mac: &M,
    parent: LocalIdentityId,
    address: &PublicKey,
    options: &SendOptions,
) {
    let Some(peer) = state.borrow_mut().pfs.begin_close(address) else {
        return;
    };
    // Only the acknowledgment says the peer dropped its half.
    // The retired session holds the peer's key, so it can be sent to
    // without making it a contact.
    let options = &options.clone().with_ack_requested(true);
    let (sent, token) = match send_pfs_command(
        mac,
        parent,
        &peer,
        None,
        &MacCommand::EndPfsSession,
        options,
    )
    .await
    {
        Ok(receipt) => (true, receipt.map(|receipt| SendToken::new(parent, receipt))),
        Err(_) => (false, None),
    };
    state.borrow_mut().pfs.close_queued(address, sent, token);
}

/// Drop the retired sessions that are over, and return the peers of those
/// that ended by the peer acknowledging their close.
#[cfg(feature = "software-crypto")]
pub(crate) async fn settle_retired<M: MacBackend>(
    state: &RefCell<LocalNodeState>,
    mac: &M,
    now_ms: u64,
) -> Vec<PublicKey> {
    let mut closed = Vec::new();
    loop {
        let finished = state.borrow_mut().pfs.take_finished_retired(now_ms);
        let Some((address, peer, acknowledged)) = finished else {
            return closed;
        };
        forget_retired_session(mac, &address, &peer).await;
        if acknowledged {
            closed.push(peer);
        }
    }
}

/// Put a [`Requested`](PfsState::Requested) session with `peer` in the table
/// under a fresh key, and return that key. A session already established
/// with them goes on being used until this one is established; see
/// [`establish`]. `answering` says this node is answering the peer's request
/// with `duration_minutes`, sent under frame counter `handshake_counter`.
#[cfg(feature = "software-crypto")]
async fn begin_session<M: MacBackend>(
    state: &RefCell<LocalNodeState>,
    mac: &M,
    peer: &PublicKey,
    duration_minutes: u16,
    answering: bool,
    handshake_counter: Option<u32>,
) -> Result<PublicKey, NodeError<M>> {
    let mut secret = [0u8; 32];
    mac.fill_random(&mut secret).await;
    let local_ephemeral = SoftwareIdentity::from_secret_bytes(&secret);
    secret.zeroize();
    let local_public = *local_ephemeral.public_key();
    let now_ms = mac.now_ms().await;
    let request_deadline_ms = now_ms.saturating_add(PFS_REQUEST_TIMEOUT_MS);
    state.borrow_mut().pfs.install(PfsSession {
        peer_long_term: *peer,
        local_ephemeral_id: LocalIdentityId(u8::MAX),
        local_ephemeral: local_public,
        peer_ephemeral: PublicKey([0u8; 32]),
        expires_ms: now_ms.saturating_add(u64::from(duration_minutes) * 60_000),
        state: PfsState::Requested,
        request_deadline_ms,
        answered_minutes: answering.then_some(duration_minutes),
        handshake_counter,
        undelivered: 0,
        response: None,
        pending_local: Some(local_ephemeral),
    })?;
    // A request nobody answers has to be noticed on a quiet radio.
    mac.wake_by(request_deadline_ms).await;
    // The peer asking for a new session shows it dropped the retired one.
    // This node's own request replaces it only once established.
    if answering {
        forget_retired(state, mac, peer).await;
    }
    Ok(local_public)
}

/// Drop the retired session with `peer`, if any, and stop answering to its
/// address.
#[cfg(feature = "software-crypto")]
async fn forget_retired<M: MacBackend>(state: &RefCell<LocalNodeState>, mac: &M, peer: &PublicKey) {
    let retired = state.borrow_mut().pfs.take_retired_peer(peer);
    if let Some(address) = retired {
        forget_retired_session(mac, &address, peer).await;
    }
}

/// Activate the session waiting with `peer`, and return its local key, or
/// `None` if none is waiting or it left the table while its identity was
/// being registered. `handshake_counter` is the frame counter of the peer's
/// half of the handshake.
///
/// This is where a new session replaces one already established with the
/// peer: on accepting the response, or on answering the request. The old
/// one is released first, so that its slot in the MAC is free for this
/// one's.
#[cfg(feature = "software-crypto")]
async fn establish<M: MacBackend>(
    state: &RefCell<LocalNodeState>,
    mac: &M,
    parent: LocalIdentityId,
    peer: &PublicKey,
    peer_ephemeral: PublicKey,
    duration_minutes: u16,
    handshake_counter: Option<u32>,
) -> Result<Option<PublicKey>, NodeError<M>> {
    let Some(local_ephemeral) = state.borrow_mut().pfs.take_pending(peer) else {
        return Ok(None);
    };
    let local_public = *local_ephemeral.public_key();
    let replaced = state.borrow_mut().pfs.take_established(peer);
    if let Some(replaced) = replaced {
        release(state, mac, replaced).await;
    }
    let activated = activate_identity(
        state,
        mac,
        parent,
        *peer,
        local_ephemeral,
        peer_ephemeral,
        duration_minutes,
    )
    .await;
    let active = match activated {
        Ok(active) => active,
        Err(error) => {
            abandon(state, mac, &local_public).await;
            return Err(error);
        }
    };
    if state
        .borrow_mut()
        .pfs
        .activate(peer_ephemeral, &active, handshake_counter)
    {
        // A new session with the peer replaces a retired one.
        forget_retired(state, mac, peer).await;
        return Ok(Some(local_public));
    }
    let _ = mac.remove_ephemeral(active.local_ephemeral_id).await;
    release_session_peers(mac, peer, &peer_ephemeral).await;
    Ok(None)
}

/// Whether `key` may stand as `peer`'s half of a new session, counting it
/// when it may not.
///
/// The session holds the key's peer slot for its life, the address its
/// traffic is credited to `peer` under, and gives it back when it ends. So
/// it must be no address this node already answers to or sends to: not one
/// of its own keys, not a registered peer's, and not another session's.
#[cfg(feature = "software-crypto")]
async fn admit_peer_ephemeral<M: MacBackend>(
    state: &RefCell<LocalNodeState>,
    mac: &M,
    parent: LocalIdentityId,
    peer: &PublicKey,
    key: &PublicKey,
) -> bool {
    let in_table = state.borrow().pfs.sessions().iter().any(|session| {
        session.local_ephemeral == *key
            || (session.state.has_keys() && session.peer_ephemeral == *key)
    });
    let mut known = *key == *peer || in_table;
    if !known {
        known = mac.identity_public_key(parent).await == Some(*key)
            || mac.is_local_identity_key(key).await;
    }
    if !known {
        mac.for_each_peer(&mut |registered| known |= registered == *key)
            .await;
    }
    if known {
        state.borrow_mut().pfs.note_refused_ephemeral_key();
    }
    !known
}

/// Drop the session under `local_ephemeral`, if it is still in the table,
/// when setting it up has failed.
#[cfg(feature = "software-crypto")]
async fn abandon<M: MacBackend>(
    state: &RefCell<LocalNodeState>,
    mac: &M,
    local_ephemeral: &PublicKey,
) {
    let session = state.borrow_mut().pfs.take_local(local_ephemeral);
    if let Some(session) = session {
        release(state, mac, session).await;
    }
}

/// Give back what a session removed from the table holds in the MAC: its
/// local identity and its holds on the peer's slots (see
/// [`hold_session_peers`]). A contact the application added under either
/// key keeps its slot.
#[cfg(feature = "software-crypto")]
async fn release<M: MacBackend>(state: &RefCell<LocalNodeState>, mac: &M, session: PfsSession) {
    if session.state.has_keys() {
        LocalNodeState::remove_session_identity(state, mac, session.local_ephemeral_id).await;
        release_session_peers(mac, &session.peer_long_term, &session.peer_ephemeral).await;
    }
}

/// Hold the peer's slots for a session's life: under its ephemeral key,
/// which the session's traffic comes from, and under its long-term key,
/// which the handshake and the End come from by hint. Forgetting the
/// contact meanwhile leaves the End resolvable.
#[cfg(feature = "software-crypto")]
async fn hold_session_peers<M: MacBackend>(
    mac: &M,
    peer: PublicKey,
    peer_ephemeral: PublicKey,
) -> Result<(), NodeError<M>> {
    mac.hold_peer(peer, PeerHolder::Session).await?;
    if let Err(error) = mac.hold_peer(peer_ephemeral, PeerHolder::Session).await {
        let _ = mac.release_peer(&peer, PeerHolder::Session).await;
        return Err(error.into());
    }
    Ok(())
}

/// Give back the holds [`hold_session_peers`] took.
#[cfg(feature = "software-crypto")]
async fn release_session_peers<M: MacBackend>(
    mac: &M,
    peer: &PublicKey,
    peer_ephemeral: &PublicKey,
) {
    let _ = mac.release_peer(peer_ephemeral, PeerHolder::Session).await;
    let _ = mac.release_peer(peer, PeerHolder::Session).await;
}

#[cfg(feature = "software-crypto")]
struct ActivatedPfsIdentity {
    local_ephemeral_id: LocalIdentityId,
    local_public: PublicKey,
    expires_ms: u64,
}

#[cfg(feature = "software-crypto")]
async fn activate_identity<M: MacBackend>(
    state: &RefCell<LocalNodeState>,
    mac: &M,
    parent: LocalIdentityId,
    peer: PublicKey,
    local_ephemeral: SoftwareIdentity,
    peer_ephemeral: PublicKey,
    duration_minutes: u16,
) -> Result<ActivatedPfsIdentity, NodeError<M>> {
    hold_session_peers(mac, peer, peer_ephemeral).await?;
    let local_public = *local_ephemeral.public_key();
    let session_peer = umsh_mac::PfsSessionPeer {
        long_term: peer,
        ephemeral: peer_ephemeral,
    };
    let registered = mac
        .register_ephemeral(parent, local_ephemeral.clone(), session_peer)
        .await;
    // A closed contact exchange still awaiting its last acknowledgments
    // never keeps a session from being established.
    let registered = match registered {
        Err(crate::mac::MacBackendError::Capacity(_))
            if LocalNodeState::give_way_from_retiring_meets(state, mac).await =>
        {
            mac.register_ephemeral(parent, local_ephemeral, session_peer)
                .await
        }
        registered => registered,
    };
    let local_ephemeral_id = match registered {
        Ok(id) => id,
        Err(error) => {
            release_session_peers(mac, &peer, &peer_ephemeral).await;
            return Err(error.into());
        }
    };
    let now_ms = mac.now_ms().await;
    Ok(ActivatedPfsIdentity {
        local_ephemeral_id,
        local_public,
        expires_ms: now_ms.saturating_add(u64::from(duration_minutes) * 60_000),
    })
}

#[cfg(feature = "software-crypto")]
/// Send one PFS control command, naming this node by hint whatever
/// `options` say. A session is opened only between contacts, and a node
/// holds the long-term key of a peer it holds a session with until the
/// session ends, so the peer can resolve the hint; one that could not
/// would refuse the request anyway. A full key would only put the
/// long-term key on the air in the clear.
///
/// `group` carries the response-carriage rule: it is `Some` when this
/// command answers a request that arrived as a group unicast, and the answer
/// stays on that group rather than naming both parties in the clear.
async fn send_pfs_command<M: MacBackend>(
    mac: &M,
    from: LocalIdentityId,
    peer: &PublicKey,
    group: Option<GroupKey>,
    command: &MacCommand<'_>,
    options: &SendOptions,
) -> Result<Option<SendReceipt>, NodeError<M>> {
    let options = &SendOptions {
        full_source: false,
        ..options.clone()
    };
    let mut body = [0u8; 80];
    let len = mac_command::encode(command, &mut body)?;
    let mut payload = Vec::with_capacity(len + 1);
    payload.push(PayloadType::MacCommand as u8);
    payload.extend_from_slice(&body[..len]);
    match group {
        Some(group) => mac
            .send_group_unicast(from, peer, &group, &payload, options)
            .await
            .map_err(Into::into),
        None => mac
            .send_unicast(from, peer, &payload, options)
            .await
            .map_err(Into::into),
    }
}
