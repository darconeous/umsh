//! Contact exchange: payload type 10, "Meet" (app-meet.md).
//!
//! Two people standing together each open Add peer. Their devices announce
//! themselves under a throwaway session key, showing only a model and a color
//! derived from that key. One asks, the other accepts, both read a six-digit
//! code off their screens, and each device sends its own key and identity
//! when its holder presses Same.
//!
//! [`Meet`] is the sans-IO state machine. The caller owns the session key's
//! MAC identity, feeds received frames and the clock in, and carries out the
//! [`MeetAction`]s it queues. It never touches a radio, a clock, or a random
//! source of its own: every draw comes from the seed passed to
//! [`Meet::start`], expanded by HMAC.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use umsh_core::PayloadType;
use umsh_core::PublicKey;
use umsh_core::options::OptionDecoder;
use umsh_crypto::Sha256Provider;
use umsh_crypto::software::SoftwareSha256;
use zeroize::Zeroize;

use crate::{IdentitySignature, NodeIdentityPayload};

mod meeting;
pub use meeting::{AskEnd, Exchange, MeetCommand, Meeting, Nearby, NearbyId};

/// The only version this implementation speaks.
pub const VERSION: u8 = 1;

/// Length of the commitment a Request carries.
pub const COMMITMENT_LEN: usize = 32;
/// Length of the nonces Accept and Reveal carry.
pub const NONCE_LEN: usize = 16;
/// Length of an Identity's signature, when it carries one.
pub const SIGNATURE_LEN: usize = 64;

/// Codes run 000000–999999.
pub const CODE_MODULUS: u32 = 1_000_000;
/// Two same-model devices whose hues are this close look alike on Nearby.
pub const CLOSE_HUE_STEPS: u8 = 24;

/// Request→Accept, as the asker waits.
pub const REQUEST_TIMEOUT_MS: u64 = 60_000;
/// A pending Request lapses, with nothing sent, this long after it arrived:
/// inside the asker's [`REQUEST_TIMEOUT_MS`].
pub const PENDING_LAPSE_MS: u64 = 55_000;
/// A device whose Request we withdrew is not asked again this soon, so an
/// Accept that crossed the withdrawal is not taken for an Accept of the new
/// Request.
pub const REASK_HOLDOFF_MS: u64 = 5_000;
/// Accept→Reveal.
pub const REVEAL_TIMEOUT_MS: u64 = 10_000;
/// Code shown, nobody has pressed anything.
pub const COMPARE_TIMEOUT_MS: u64 = 120_000;
/// Own Identity sent→theirs.
pub const IDENTITY_TIMEOUT_MS: u64 = 120_000;
/// The shortest periodic Hello interval.
pub const MIN_HELLO_INTERVAL_MS: u64 = 5_000;
/// A row ages out after this many Hello intervals of silence.
pub const ROW_LIFETIME_INTERVALS: u64 = 3;
/// The answering Hello goes out this long after first hearing a new key.
pub const REPLY_HELLO_DELAY_MS: core::ops::RangeInclusive<u64> = 500..=2_000;
/// Most devices listed at once. Every pending Request holds a row, so this
/// also bounds how many are pending.
pub const MAX_ROWS: usize = 16;
/// Most rows that Requests from devices never heard may hold, so however
/// many fresh keys ask, the rest of the rows stay for devices whose Hellos
/// were heard.
pub const MAX_UNHEARD_ROWS: usize = 4;
/// Most keys remembered as declined in one session; the oldest goes first.
const MAX_DECLINED: usize = MAX_ROWS;
/// Most devices remembered as ones whose Request we withdrew; the oldest
/// goes first.
const MAX_WITHDRAWN: usize = MAX_ROWS;
/// Every Meet frame, and every ack for one, goes out at this power in dBm,
/// or the least the radio can transmit if that is more.
pub const TX_POWER_DBM: i8 = -9;

const COMMIT_LABEL: &[u8] = b"UMSH meet commit";
const CODE_LABEL: &[u8] = b"UMSH meet code";
const COLOR_LABEL: &[u8] = b"UMSH meet color";
const DRAW_LABEL: &[u8] = b"UMSH meet draw";
const NONCE_LABEL: &[u8] = b"UMSH meet nonce";

/// Message kinds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum MeetKind {
    Hello = 0,
    Request = 1,
    Accept = 2,
    Reveal = 3,
    Identity = 4,
    End = 5,
}

impl MeetKind {
    pub fn from_byte(value: u8) -> Option<Self> {
        Some(match value {
            0 => Self::Hello,
            1 => Self::Request,
            2 => Self::Accept,
            3 => Self::Reveal,
            4 => Self::Identity,
            5 => Self::End,
            _ => return None,
        })
    }
}

/// Why an exchange ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndReason {
    /// The asked side declined.
    NotNow,
    /// The asked side is in another exchange.
    Busy,
    /// A holder pressed Different.
    Different,
    /// A holder backed out or closed Add peer.
    Left,
    /// A step took too long.
    TimedOut,
    /// A frame inside the exchange was malformed or did not check out.
    Failed,
    /// A reason this implementation does not know; it still ends the exchange.
    Unknown(u8),
}

impl EndReason {
    pub fn from_byte(value: u8) -> Self {
        match value {
            0 => Self::NotNow,
            1 => Self::Busy,
            2 => Self::Different,
            3 => Self::Left,
            4 => Self::TimedOut,
            5 => Self::Failed,
            n => Self::Unknown(n),
        }
    }

    pub fn as_byte(self) -> u8 {
        match self {
            Self::NotNow => 0,
            Self::Busy => 1,
            Self::Different => 2,
            Self::Left => 3,
            Self::TimedOut => 4,
            Self::Failed => 5,
            Self::Unknown(n) => n,
        }
    }
}

/// One decoded Meet message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MeetMessage<'a> {
    Hello { model: u16 },
    Request { commitment: [u8; COMMITMENT_LEN] },
    Accept { nonce: [u8; NONCE_LEN] },
    Reveal { nonce: [u8; NONCE_LEN] },
    Identity(IdentityBody<'a>),
    End { reason: EndReason },
}

/// An Identity's body: the sender's long-term key and its node identity
/// payload, exactly as received.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityBody<'a> {
    pub key: PublicKey,
    pub payload: &'a [u8],
    pub identity: NodeIdentityPayload,
    /// Whether a signature by `key` covers `payload`. An unsigned payload
    /// is accepted but is not linked to `key`.
    pub signed: bool,
}

/// Why a Meet body did not decode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MeetParseError {
    /// Empty body.
    Truncated,
    /// A version this implementation does not speak.
    Version(u8),
    /// A kind this version does not define.
    Kind(u8),
    /// A body of the wrong length for its kind.
    Length,
    /// An Identity whose node identity payload does not parse, whose
    /// terminator is followed by anything but a signature, or whose
    /// signature does not verify.
    Identity,
}

impl<'a> MeetMessage<'a> {
    /// Decode `body`: the payload after its payload-type byte.
    pub fn parse(body: &'a [u8]) -> Result<Self, MeetParseError> {
        let [version, rest @ ..] = body else {
            return Err(MeetParseError::Truncated);
        };
        if *version != VERSION {
            return Err(MeetParseError::Version(*version));
        }
        let [kind, rest @ ..] = rest else {
            return Err(MeetParseError::Truncated);
        };
        let kind = MeetKind::from_byte(*kind).ok_or(MeetParseError::Kind(*kind))?;
        Ok(match kind {
            MeetKind::Hello => {
                let model: [u8; 2] = rest.try_into().map_err(|_| MeetParseError::Length)?;
                Self::Hello {
                    model: u16::from_be_bytes(model),
                }
            }
            MeetKind::Request => Self::Request {
                commitment: rest.try_into().map_err(|_| MeetParseError::Length)?,
            },
            MeetKind::Accept => Self::Accept {
                nonce: rest.try_into().map_err(|_| MeetParseError::Length)?,
            },
            MeetKind::Reveal => Self::Reveal {
                nonce: rest.try_into().map_err(|_| MeetParseError::Length)?,
            },
            MeetKind::Identity => Self::Identity(parse_identity(rest)?),
            MeetKind::End => {
                let [reason] = rest else {
                    return Err(MeetParseError::Length);
                };
                Self::End {
                    reason: EndReason::from_byte(*reason),
                }
            }
        })
    }

    /// Encode as a whole payload, payload-type byte first.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(3 + 32);
        out.push(PayloadType::Meet as u8);
        out.push(VERSION);
        match self {
            Self::Hello { model } => {
                out.push(MeetKind::Hello as u8);
                out.extend_from_slice(&model.to_be_bytes());
            }
            Self::Request { commitment } => {
                out.push(MeetKind::Request as u8);
                out.extend_from_slice(commitment);
            }
            Self::Accept { nonce } => {
                out.push(MeetKind::Accept as u8);
                out.extend_from_slice(nonce);
            }
            Self::Reveal { nonce } => {
                out.push(MeetKind::Reveal as u8);
                out.extend_from_slice(nonce);
            }
            Self::Identity(body) => return encode_identity(&body.key, body.payload),
            Self::End { reason } => {
                out.push(MeetKind::End as u8);
                out.push(reason.as_byte());
            }
        }
        out
    }
}

/// Encode an Identity from a long-term key and its node identity payload
/// (signed or not).
pub fn encode_identity(key: &PublicKey, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(3 + 32 + payload.len());
    out.extend_from_slice(&[PayloadType::Meet as u8, VERSION, MeetKind::Identity as u8]);
    out.extend_from_slice(&key.0);
    out.extend_from_slice(payload);
    out
}

/// The Identity body runs to the end of the frame: the key, then a node
/// identity payload whose options end either at the end of the frame
/// (unsigned) or at a 0xFF followed by exactly a signature.
fn parse_identity(rest: &[u8]) -> Result<IdentityBody<'_>, MeetParseError> {
    let (key, payload) = rest
        .split_first_chunk::<32>()
        .ok_or(MeetParseError::Length)?;
    let key = PublicKey(*key);
    if payload.len() < 2 || !umsh_crypto::is_valid_ed25519_public_key(&key) {
        return Err(MeetParseError::Identity);
    }
    // `from_bytes` reads a 0xFF with nothing after it as unsigned, and the
    // two encodings must not mean the same thing here, so find where the
    // options end first.
    let options = &payload[2..];
    let mut decoder = OptionDecoder::new(options);
    let marker = loop {
        let at = decoder.position();
        match decoder.next() {
            Some(Ok(_)) => {}
            Some(Err(_)) => return Err(MeetParseError::Identity),
            None => break at < options.len(),
        }
    };
    if marker && decoder.remainder().len() != SIGNATURE_LEN {
        return Err(MeetParseError::Identity);
    }
    let identity =
        NodeIdentityPayload::from_bytes(payload).map_err(|_| MeetParseError::Identity)?;
    let signed = match identity.signature_state(&key, payload) {
        IdentitySignature::Valid => true,
        IdentitySignature::Unsigned => false,
        IdentitySignature::Invalid => return Err(MeetParseError::Identity),
    };
    Ok(IdentityBody {
        key,
        payload,
        identity,
        signed,
    })
}

/// `C_A = H("UMSH meet commit" ‖ S_A ‖ S_B ‖ N_A)`, where A asked.
pub fn commitment(
    asker: &PublicKey,
    asked: &PublicKey,
    asker_nonce: &[u8; NONCE_LEN],
) -> [u8; COMMITMENT_LEN] {
    SoftwareSha256.hash(&[COMMIT_LABEL, &asker.0, &asked.0, asker_nonce])
}

/// `H("UMSH meet code" ‖ S_A ‖ S_B ‖ N_A ‖ N_B)`, the digest [`code`]
/// reduces.
pub fn code_digest(
    asker: &PublicKey,
    asked: &PublicKey,
    asker_nonce: &[u8; NONCE_LEN],
    asked_nonce: &[u8; NONCE_LEN],
) -> [u8; 32] {
    SoftwareSha256.hash(&[CODE_LABEL, &asker.0, &asked.0, asker_nonce, asked_nonce])
}

/// The six-digit code both holders compare.
pub fn code(
    asker: &PublicKey,
    asked: &PublicKey,
    asker_nonce: &[u8; NONCE_LEN],
    asked_nonce: &[u8; NONCE_LEN],
) -> u32 {
    let digest = code_digest(asker, asked, asker_nonce, asked_nonce);
    u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) % CODE_MODULUS
}

/// The session color's hue step, one of 256 around the OKLCH circle.
pub fn session_hue(session: &PublicKey) -> u8 {
    SoftwareSha256.hash(&[COLOR_LABEL, &session.0])[0]
}

include!(concat!(env!("OUT_DIR"), "/session_colors.rs"));

/// The session color, as `0xRRGGBB`, that a device shows for `session`.
pub fn session_color(session: &PublicKey) -> u32 {
    SESSION_COLORS[usize::from(session_hue(session))]
}

/// Whether two hue steps are near enough to be mistaken for each other.
pub fn hues_close(a: u8, b: u8) -> bool {
    let d = a.wrapping_sub(b);
    d.min(d.wrapping_neg()) <= CLOSE_HUE_STEPS
}

/// A device announcing itself on Nearby.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NearbyRow {
    /// Its session key: the address for every unicast in an exchange.
    pub key: PublicKey,
    /// Its model id, or 0 until a Hello from it is heard (a row a Request
    /// added).
    pub model: u16,
    pub hue: u8,
    /// Signal of the last Hello heard, when the bearer reports it.
    pub rssi: Option<i16>,
    pub last_heard_ms: u64,
}

/// Where this session stands: the attempt, if any, and our own Request.
/// Requests from others are [`Meet::pending`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MeetStage {
    pub phase: MeetPhase,
    /// The device our own Request is out to, while it awaits an answer.
    pub asking: Option<PublicKey>,
}

/// Where the attempt stands. An attempt begins at an Accept, sent or
/// received.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MeetPhase {
    /// No session key: before [`Meet::start`] or after [`Meet::close`].
    Closed,
    /// Listed on Nearby, no attempt. Requests may be out and pending.
    Idle,
    /// We agreed; waiting for `peer` to reveal.
    Accepted { peer: PublicKey },
    /// Both hold the code. `sent` once our holder pressed Same.
    Comparing {
        peer: PublicKey,
        code: u32,
        sent: bool,
    },
    /// The attempt ended without an exchange. The session key is spent.
    Ended(EndReason),
    /// Both identities crossed. The session key is spent.
    Exchanged,
}

impl MeetPhase {
    /// The peer of the attempt in progress.
    pub fn peer(&self) -> Option<PublicKey> {
        match self {
            Self::Accepted { peer } | Self::Comparing { peer, .. } => Some(*peer),
            _ => None,
        }
    }
}

/// The other device's identity once both holders pressed Same.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exchanged {
    pub key: PublicKey,
    /// The node identity payload as received, signature and all.
    pub payload: Vec<u8>,
    pub identity: NodeIdentityPayload,
    /// A valid signature by `key` covers `payload`. Without one the name
    /// and the rest are not linked to `key`.
    pub signed: bool,
}

/// Work for the caller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MeetAction {
    /// Send `frame` from the session identity: to `to`, ack-requested and
    /// not flooded, or as a broadcast with the full source when `to` is
    /// `None`. `last` marks the session's last frame to `to` (an End), which
    /// needs no peer slot held for the session's life.
    Send {
        to: Option<PublicKey>,
        frame: Vec<u8>,
        last: bool,
    },
    /// This session's color is too close to another device of the same
    /// model: draw a new session key and [`start`](Meet::start) again.
    Renew,
    /// The rows or the stage changed.
    Changed,
    /// Our own Request to `peer` ended without an attempt: answered with
    /// an End, or timed out. The session key is kept.
    AskEnded { peer: PublicKey, reason: EndReason },
    /// The exchange completed.
    Exchanged(Exchanged),
}

/// Frames dropped with accounting.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MeetStats {
    /// Outside an exchange, a frame that did not decode or rode the wrong
    /// packet family.
    pub malformed: u32,
    /// From the attempt's peer, the device we asked, or a device whose
    /// Request is pending: well-formed but not expected now.
    pub out_of_order: u32,
    /// From a session key this one has nothing in progress with.
    pub foreign: u32,
    /// An Identity carrying this device's own key.
    pub own_key: u32,
    /// A Hello or Request from a new device while every row it may take
    /// was taken.
    pub rows_full: u32,
    /// A Request that replaced an earlier one pending from the same key.
    pub pending_replaced: u32,
}

struct Session {
    key: PublicKey,
    seed: [u8; 32],
    draws: u32,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

/// Our own Request, awaiting an answer.
#[derive(Clone, Copy)]
struct Outgoing {
    peer: PublicKey,
    since: u64,
    /// `peer`'s own Request to us crossed this one and, ours standing, was
    /// set aside: the next End(Left) or End(TimedOut) from `peer` withdraws
    /// that Request, not answers ours.
    crossed: bool,
}

/// A Request from `peer`, awaiting our holder.
#[derive(Clone, Copy)]
struct Pending {
    peer: PublicKey,
    commitment: [u8; COMMITMENT_LEN],
    since: u64,
}

/// How an attempt begins.
enum Begin {
    /// We accept `peer`'s Request, which carried this commitment.
    Accept([u8; COMMITMENT_LEN]),
    /// `peer` accepted ours with this nonce.
    Reveal([u8; NONCE_LEN]),
}

enum Attempt {
    Idle,
    Accepted {
        peer: PublicKey,
        commitment: [u8; COMMITMENT_LEN],
        nonce: [u8; NONCE_LEN],
        since: u64,
    },
    Comparing {
        peer: PublicKey,
        code: u32,
        sent: bool,
        theirs: Option<Exchanged>,
        since: u64,
    },
    Ended(EndReason),
    Exchanged,
}

impl Attempt {
    fn peer(&self) -> Option<PublicKey> {
        match self {
            Self::Accepted { peer, .. } | Self::Comparing { peer, .. } => Some(*peer),
            _ => None,
        }
    }

    fn deadline(&self) -> Option<u64> {
        match self {
            Self::Accepted { since, .. } => Some(since + REVEAL_TIMEOUT_MS),
            Self::Comparing { sent, since, .. } => Some(
                since
                    + if *sent {
                        IDENTITY_TIMEOUT_MS
                    } else {
                        COMPARE_TIMEOUT_MS
                    },
            ),
            _ => None,
        }
    }
}

/// The contact-exchange state machine for one Add peer visit.
///
/// It spans session renewals so Nearby keeps its rows, but each session key
/// carries at most one attempt: once an attempt ends, for any reason, the
/// caller must retire the key and start again with a fresh one. An attempt
/// begins at an Accept. Before that, Requests come and go without spending
/// the key: any number from others may be pending, and one of our own may
/// be out.
pub struct Meet {
    own: PublicKey,
    model: u16,
    hello_interval_ms: u64,
    session: Option<Session>,
    attempt: Attempt,
    outgoing: Option<Outgoing>,
    /// In arrival order.
    pending: Vec<Pending>,
    /// Keys whose Requests our holder declined: answered Not now from then
    /// on.
    declined: VecDeque<PublicKey>,
    /// Devices whose Request from us ended, by our withdrawal, its timeout
    /// or their End, and when: an Accept from one may still be on its way.
    withdrawn: VecDeque<(PublicKey, u64)>,
    rows: Vec<NearbyRow>,
    next_hello: u64,
    reply_pending: bool,
    renew_pending: bool,
    actions: VecDeque<MeetAction>,
    stats: MeetStats,
}

impl Meet {
    /// `own` is this device's long-term key and `hello_interval_ms` the
    /// periodic Hello interval for the current preset (raised to at least
    /// [`MIN_HELLO_INTERVAL_MS`]).
    pub fn new(own: PublicKey, model: u16, hello_interval_ms: u64) -> Self {
        Self {
            own,
            model,
            hello_interval_ms: hello_interval_ms.max(MIN_HELLO_INTERVAL_MS),
            session: None,
            attempt: Attempt::Idle,
            outgoing: None,
            pending: Vec::new(),
            declined: VecDeque::new(),
            withdrawn: VecDeque::new(),
            rows: Vec::new(),
            next_hello: 0,
            reply_pending: false,
            renew_pending: false,
            actions: VecDeque::new(),
            stats: MeetStats::default(),
        }
    }

    /// Begin a session under a freshly drawn key. `seed` is fresh randomness
    /// that every nonce and jitter of this session is drawn from.
    ///
    /// Its Ends must leave from the old key, so what is in progress under it
    /// is [`retire`](Self::retire)d, and its actions carried out, first;
    /// what is not is dropped without a word to anyone.
    pub fn start(&mut self, now_ms: u64, key: PublicKey, seed: [u8; 32]) {
        self.session = Some(Session {
            key,
            seed,
            draws: 0,
        });
        self.attempt = Attempt::Idle;
        self.outgoing = None;
        self.pending.clear();
        self.declined.clear();
        self.withdrawn.clear();
        self.next_hello = now_ms;
        self.reply_pending = false;
        self.renew_pending = false;
        self.changed();
        self.tick(now_ms);
    }

    /// Leave Add peer: [`retire`](Self::retire) everything under the
    /// session key and give it up.
    pub fn close(&mut self, now_ms: u64) {
        self.retire(now_ms);
        self.session = None;
        self.changed();
    }

    /// Before the session key goes: withdraw our Request, tell each pending
    /// asker we left, and back out of any attempt.
    pub fn retire(&mut self, now_ms: u64) {
        self.withdraw(now_ms);
        for pending in core::mem::take(&mut self.pending) {
            self.send_end(pending.peer, EndReason::Left);
            self.changed();
        }
        if let Some(peer) = self.attempt.peer() {
            self.end_with(peer, EndReason::Left);
        }
    }

    /// The holder backed out: of the attempt in progress if there is one,
    /// else of our own Request.
    pub fn cancel(&mut self, now_ms: u64) {
        if let Some(peer) = self.attempt.peer() {
            self.end_with(peer, EndReason::Left);
        } else {
            self.withdraw(now_ms);
        }
    }

    /// The holder tapped `peer`'s row. If `peer` asked us, this accepts and
    /// the attempt begins; otherwise it asks `peer`, withdrawing any earlier
    /// Request of ours. Returns whether `peer` is now asked or accepted.
    pub fn ask(&mut self, now_ms: u64, peer: PublicKey) -> bool {
        let Some(own) = self.session_key() else {
            return false;
        };
        if !matches!(self.attempt, Attempt::Idle) || self.renew_pending {
            return false;
        }
        if let Some(pending) = self.pending.iter().find(|pending| pending.peer == peer) {
            let commitment = pending.commitment;
            self.begin_attempt(now_ms, peer, Begin::Accept(commitment));
            return true;
        }
        if self.outgoing_peer() == Some(peer) {
            return true;
        }
        // Asking again this soon, an Accept that crossed the withdrawal
        // would be taken for an Accept of the new Request.
        if self
            .withdrawn_at(peer, now_ms)
            .is_some_and(|at| now_ms < at + REASK_HOLDOFF_MS)
            || !self.rows.iter().any(|row| row.key == peer)
        {
            return false;
        }
        if let Some(old) = self.outgoing.take() {
            self.send_end(old.peer, EndReason::Left);
            self.note_withdrawn(old.peer, now_ms);
        }
        let nonce = self.ask_nonce(&peer);
        let commitment = commitment(&own, &peer, &nonce);
        self.send(Some(peer), MeetMessage::Request { commitment });
        self.outgoing = Some(Outgoing {
            peer,
            since: now_ms,
            crossed: false,
        });
        self.changed();
        true
    }

    /// Decline `peer`'s pending Request. Its later Requests under this key
    /// are answered Not now. The session key is kept.
    pub fn decline(&mut self, _now_ms: u64, peer: PublicKey) -> bool {
        let Some(index) = self.pending.iter().position(|pending| pending.peer == peer) else {
            return false;
        };
        self.pending.remove(index);
        self.send_end(peer, EndReason::NotNow);
        if !self.declined.contains(&peer) {
            if self.declined.len() >= MAX_DECLINED {
                self.declined.pop_front();
            }
            self.declined.push_back(peer);
        }
        self.changed();
        true
    }

    /// Withdraw our own Request. The session key is kept.
    pub fn withdraw(&mut self, now_ms: u64) -> bool {
        let Some(outgoing) = self.outgoing.take() else {
            return false;
        };
        self.send_end(outgoing.peer, EndReason::Left);
        self.note_withdrawn(outgoing.peer, now_ms);
        self.changed();
        true
    }

    /// Our holder found the codes the same: send `identity`, our node
    /// identity payload, signed by our long-term key when it can be.
    pub fn same(&mut self, now_ms: u64, identity: &[u8]) -> bool {
        let Attempt::Comparing {
            peer, sent: false, ..
        } = self.attempt
        else {
            return false;
        };
        let frame = encode_identity(&self.own, identity);
        self.actions.push_back(MeetAction::Send {
            to: Some(peer),
            frame,
            last: false,
        });
        if let Attempt::Comparing {
            sent,
            theirs,
            since,
            ..
        } = &mut self.attempt
        {
            *sent = true;
            *since = now_ms;
            if let Some(theirs) = theirs.take() {
                self.complete(theirs);
                return true;
            }
        }
        self.changed();
        true
    }

    /// Our holder found the codes different: end the exchange and drop
    /// whatever arrived.
    pub fn different(&mut self, _now_ms: u64) -> bool {
        let Attempt::Comparing { peer, .. } = self.attempt else {
            return false;
        };
        self.end_with(peer, EndReason::Different);
        true
    }

    /// Feed one received Meet frame. `body` is the payload after its
    /// payload-type byte, `from` the full source key, and `broadcast`
    /// whether it rode a broadcast rather than a unicast.
    pub fn hear(
        &mut self,
        now_ms: u64,
        from: PublicKey,
        broadcast: bool,
        rssi: Option<i16>,
        body: &[u8],
    ) {
        let own_session = self.session_key();
        if own_session == Some(from) {
            return;
        }
        // A unicast from the peer of the attempt in progress is inside the
        // exchange: anything wrong with it ends the exchange. Anything else
        // is dropped with accounting and never answered.
        let inside = !broadcast && self.attempt.peer() == Some(from);
        let message = match MeetMessage::parse(body) {
            Ok(message) if broadcast == matches!(message, MeetMessage::Hello { .. }) => message,
            _ if inside => {
                self.end_with(from, EndReason::Failed);
                return;
            }
            _ => {
                self.stats.malformed += 1;
                return;
            }
        };
        match message {
            MeetMessage::Hello { model } => self.hello(now_ms, from, model, rssi),
            _ if own_session.is_none() => self.stats.foreign += 1,
            MeetMessage::Request { commitment } => self.request(now_ms, from, commitment),
            MeetMessage::Accept { nonce } => {
                if self.attempt.peer() == Some(from) {
                    self.stats.out_of_order += 1;
                } else if self.outgoing_peer() == Some(from) {
                    self.begin_attempt(now_ms, from, Begin::Reveal(nonce));
                } else if self.withdrawn_at(from, now_ms).is_some() {
                    // It crossed our withdrawal: tell it again. Its attempt
                    // ends on that, spending its key, so a Request it left
                    // pending here can no longer lead anywhere.
                    self.send_end(from, EndReason::Left);
                    self.pending.retain(|pending| pending.peer != from);
                    self.forget(from);
                    self.changed();
                } else {
                    self.unexpected(from);
                }
            }
            MeetMessage::Reveal { nonce: asker_nonce } => {
                let Attempt::Accepted {
                    peer,
                    commitment: expected,
                    nonce,
                    ..
                } = self.attempt
                else {
                    return self.unexpected(from);
                };
                if peer != from {
                    return self.unexpected(from);
                }
                let Some(own) = own_session else { return };
                if commitment(&peer, &own, &asker_nonce) != expected {
                    self.end_with(peer, EndReason::Failed);
                    return;
                }
                self.compare(now_ms, peer, code(&peer, &own, &asker_nonce, &nonce));
            }
            MeetMessage::Identity(body) => {
                let Attempt::Comparing {
                    peer, sent, theirs, ..
                } = &mut self.attempt
                else {
                    return self.unexpected(from);
                };
                if *peer != from || theirs.is_some() {
                    return self.unexpected(from);
                }
                if body.key == self.own {
                    self.stats.own_key += 1;
                    return;
                }
                let received = Exchanged {
                    key: body.key,
                    payload: body.payload.to_vec(),
                    identity: body.identity,
                    signed: body.signed,
                };
                if *sent {
                    self.complete(received);
                } else {
                    // Held until our holder decides; Different discards it.
                    *theirs = Some(received);
                }
            }
            MeetMessage::End { reason } => {
                if self.attempt.peer() == Some(from) {
                    self.attempt = Attempt::Ended(reason);
                    self.forget(from);
                    self.changed();
                } else if let Some(outgoing) = &mut self.outgoing
                    && outgoing.peer == from
                {
                    if outgoing.crossed && matches!(reason, EndReason::Left | EndReason::TimedOut) {
                        // It withdrew the Request it crossed ours with;
                        // ours still stands.
                        outgoing.crossed = false;
                        self.stats.out_of_order += 1;
                    } else {
                        self.ask_ended(now_ms, from, reason);
                    }
                } else if let Some(index) = self.pending.iter().position(|p| p.peer == from) {
                    self.pending.remove(index);
                    self.changed();
                } else {
                    self.unexpected(from);
                }
            }
        }
    }

    /// Service deadlines: Hellos, timeouts, lapsing Requests and aging
    /// rows.
    pub fn tick(&mut self, now_ms: u64) {
        let before = self.pending.len();
        self.pending
            .retain(|pending| pending.since + PENDING_LAPSE_MS > now_ms);
        if self.pending.len() != before {
            self.changed();
        }

        if let Some(outgoing) = self.outgoing
            && now_ms >= outgoing.since + REQUEST_TIMEOUT_MS
        {
            self.outgoing = None;
            self.send_end(outgoing.peer, EndReason::TimedOut);
            self.note_withdrawn(outgoing.peer, now_ms);
            self.actions.push_back(MeetAction::AskEnded {
                peer: outgoing.peer,
                reason: EndReason::TimedOut,
            });
            self.changed();
        }

        let lifetime = self.hello_interval_ms * ROW_LIFETIME_INTERVALS;
        let before = self.rows.len();
        let pending = &self.pending;
        self.rows
            .retain(|row| row_expiry(row, pending, lifetime) > now_ms);
        if self.rows.len() != before {
            self.changed();
        }

        if let (Some(peer), Some(deadline)) = (self.attempt.peer(), self.attempt.deadline())
            && now_ms >= deadline
        {
            self.end_with(peer, EndReason::TimedOut);
        }

        if self.hello_due(now_ms) {
            self.send(None, MeetMessage::Hello { model: self.model });
            let interval = self.hello_interval_ms;
            let jitter = self.draw_below(interval / 2);
            self.next_hello = now_ms + interval * 3 / 4 + jitter;
            self.reply_pending = false;
        }
    }

    /// When [`tick`](Self::tick) next has something to do.
    pub fn deadline(&self) -> Option<u64> {
        let lifetime = self.hello_interval_ms * ROW_LIFETIME_INTERVALS;
        let hello = self.hello_live().then_some(self.next_hello);
        let rows = self
            .rows
            .iter()
            .map(|row| row_expiry(row, &self.pending, lifetime))
            .min();
        let pending = self
            .pending
            .iter()
            .map(|pending| pending.since + PENDING_LAPSE_MS)
            .min();
        let outgoing = self
            .outgoing
            .map(|outgoing| outgoing.since + REQUEST_TIMEOUT_MS);
        [hello, rows, pending, outgoing, self.attempt.deadline()]
            .into_iter()
            .flatten()
            .min()
    }

    /// The next action to carry out.
    pub fn poll_action(&mut self) -> Option<MeetAction> {
        self.actions.pop_front()
    }

    pub fn stage(&self) -> MeetStage {
        let phase = if self.session.is_none() {
            MeetPhase::Closed
        } else {
            match &self.attempt {
                Attempt::Idle => MeetPhase::Idle,
                Attempt::Accepted { peer, .. } => MeetPhase::Accepted { peer: *peer },
                Attempt::Comparing {
                    peer, code, sent, ..
                } => MeetPhase::Comparing {
                    peer: *peer,
                    code: *code,
                    sent: *sent,
                },
                Attempt::Ended(reason) => MeetPhase::Ended(*reason),
                Attempt::Exchanged => MeetPhase::Exchanged,
            }
        };
        MeetStage {
            phase,
            asking: self.outgoing_peer(),
        }
    }

    /// The devices whose Requests await our holder, in arrival order.
    pub fn pending(&self) -> impl Iterator<Item = PublicKey> + '_ {
        self.pending.iter().map(|pending| pending.peer)
    }

    /// Devices heard on Nearby, oldest first.
    pub fn rows(&self) -> &[NearbyRow] {
        &self.rows
    }

    /// The current session key, whose hue is this device's own color.
    pub fn session_key(&self) -> Option<PublicKey> {
        self.session.as_ref().map(|session| session.key)
    }

    pub fn stats(&self) -> MeetStats {
        self.stats
    }

    fn hello(&mut self, now_ms: u64, from: PublicKey, model: u16, rssi: Option<i16>) {
        let hue = session_hue(&from);
        if let Some(row) = self.rows.iter_mut().find(|row| row.key == from) {
            row.model = model;
            row.rssi = rssi;
            row.last_heard_ms = now_ms;
        } else if self.rows.len() >= MAX_ROWS {
            self.stats.rows_full += 1;
            return;
        } else {
            self.rows.push(NearbyRow {
                key: from,
                model,
                hue,
                rssi,
                last_heard_ms: now_ms,
            });
            // Answer a newcomer soon, so both lists fill without waiting
            // out a whole interval.
            if self.hello_live() && !self.reply_pending {
                let span = REPLY_HELLO_DELAY_MS.end() - REPLY_HELLO_DELAY_MS.start() + 1;
                let at = now_ms + REPLY_HELLO_DELAY_MS.start() + self.draw_below(span);
                self.next_hello = self.next_hello.min(at);
                self.reply_pending = true;
            }
        }
        self.changed();

        // Of two same-model devices with colors alike, the lower session key
        // draws a new one, unless a Request either way is in play.
        if let Some(own) = self.session_key()
            && matches!(self.attempt, Attempt::Idle)
            && self.outgoing.is_none()
            && self.pending.is_empty()
            && !self.renew_pending
            && model == self.model
            && hues_close(hue, session_hue(&own))
            && own.0 < from.0
        {
            self.renew_pending = true;
            self.actions.push_back(MeetAction::Renew);
        }
    }

    fn request(&mut self, now_ms: u64, from: PublicKey, commitment: [u8; COMMITMENT_LEN]) {
        if self.attempt.peer() == Some(from) {
            self.stats.out_of_order += 1;
            return;
        }
        // Both asked each other at once. The lower session key's Request
        // stands; the higher one drops its own and agrees without asking
        // its holder, who already asked for this.
        if self.outgoing_peer() == Some(from) {
            if self.session_key().is_some_and(|own| own.0 > from.0) {
                self.begin_attempt(now_ms, from, Begin::Accept(commitment));
            } else if let Some(outgoing) = &mut self.outgoing {
                outgoing.crossed = true;
            }
            return;
        }
        if !matches!(self.attempt, Attempt::Idle) {
            // Only a device we list hears why; a stranger's Request is not
            // worth a frame.
            if self.rows.iter().any(|row| row.key == from) {
                self.send_end(from, EndReason::Busy);
            } else {
                self.stats.foreign += 1;
            }
            return;
        }
        // The key is about to go; its asker will hear nothing either way.
        if self.renew_pending {
            return;
        }
        if self.declined.contains(&from) {
            // As with Busy, only a device we list hears it again.
            if self.rows.iter().any(|row| row.key == from) {
                self.send_end(from, EndReason::NotNow);
            } else {
                self.stats.foreign += 1;
            }
            return;
        }
        if let Some(pending) = self.pending.iter_mut().find(|p| p.peer == from) {
            pending.commitment = commitment;
            pending.since = now_ms;
            self.stats.pending_replaced += 1;
            self.changed();
            return;
        }
        if !self.rows.iter().any(|row| row.key == from) {
            let unheard = self.rows.iter().filter(|row| row.model == 0).count();
            if unheard >= MAX_UNHEARD_ROWS
                || (self.rows.len() >= MAX_ROWS && !self.evict_for_request())
            {
                self.stats.rows_full += 1;
                return;
            }
            self.rows.push(NearbyRow {
                key: from,
                model: 0,
                hue: session_hue(&from),
                rssi: None,
                last_heard_ms: now_ms,
            });
        }
        self.pending.push(Pending {
            peer: from,
            commitment,
            since: now_ms,
        });
        self.changed();
    }

    /// Make room for an asker's row: drop the least recently heard row that
    /// holds no Request and is not ours to answer for.
    fn evict_for_request(&mut self) -> bool {
        let outgoing = self.outgoing_peer();
        let attempt = self.attempt.peer();
        let Some(index) = self
            .rows
            .iter()
            .enumerate()
            .filter(|(_, row)| {
                Some(row.key) != outgoing
                    && Some(row.key) != attempt
                    && !self.pending.iter().any(|pending| pending.peer == row.key)
            })
            .min_by_key(|(_, row)| row.last_heard_ms)
            .map(|(index, _)| index)
        else {
            return false;
        };
        self.rows.remove(index);
        true
    }

    /// The attempt with `peer` begins: the Accept or Reveal goes out first,
    /// then our own Request elsewhere is withdrawn and every other asker
    /// hears we are busy.
    fn begin_attempt(&mut self, now_ms: u64, peer: PublicKey, begin: Begin) {
        let Some(own) = self.session_key() else {
            return;
        };
        match begin {
            Begin::Accept(commitment) => {
                let nonce = self.draw();
                self.send(Some(peer), MeetMessage::Accept { nonce });
                self.attempt = Attempt::Accepted {
                    peer,
                    commitment,
                    nonce,
                    since: now_ms,
                };
            }
            Begin::Reveal(asked_nonce) => {
                let nonce = self.ask_nonce(&peer);
                self.send(Some(peer), MeetMessage::Reveal { nonce });
                self.attempt = Attempt::Comparing {
                    peer,
                    code: code(&own, &peer, &nonce, &asked_nonce),
                    sent: false,
                    theirs: None,
                    since: now_ms,
                };
            }
        }
        if let Some(outgoing) = self.outgoing.take()
            && outgoing.peer != peer
        {
            self.send_end(outgoing.peer, EndReason::Left);
            self.note_withdrawn(outgoing.peer, now_ms);
        }
        for pending in core::mem::take(&mut self.pending) {
            if pending.peer != peer {
                self.send_end(pending.peer, EndReason::Busy);
            }
        }
        self.changed();
    }

    fn compare(&mut self, now_ms: u64, peer: PublicKey, code: u32) {
        self.attempt = Attempt::Comparing {
            peer,
            code,
            sent: false,
            theirs: None,
            since: now_ms,
        };
        self.changed();
    }

    fn complete(&mut self, theirs: Exchanged) {
        if let Some(peer) = self.attempt.peer() {
            self.forget(peer);
        }
        self.attempt = Attempt::Exchanged;
        self.actions.push_back(MeetAction::Exchanged(theirs));
        self.changed();
    }

    /// End the attempt with `peer`, telling it why.
    fn end_with(&mut self, peer: PublicKey, reason: EndReason) {
        self.send_end(peer, reason);
        self.attempt = Attempt::Ended(reason);
        self.forget(peer);
        self.changed();
    }

    /// Our own Request to `peer` was answered with an End.
    fn ask_ended(&mut self, now_ms: u64, peer: PublicKey, reason: EndReason) {
        self.outgoing = None;
        // An Accept sent before the End is told we have gone.
        self.note_withdrawn(peer, now_ms);
        // Each of these means its key will take no Request from us again;
        // Not now leaves it listed.
        if matches!(
            reason,
            EndReason::Busy | EndReason::Left | EndReason::TimedOut | EndReason::Failed
        ) {
            self.forget(peer);
        }
        self.actions
            .push_back(MeetAction::AskEnded { peer, reason });
        self.changed();
    }

    /// Drop the row of a peer whose key is spent, so it could only lead to
    /// a Request nobody answers.
    fn forget(&mut self, peer: PublicKey) {
        self.rows.retain(|row| row.key != peer);
    }

    fn unexpected(&mut self, from: PublicKey) {
        if self.attempt.peer() == Some(from)
            || self.outgoing_peer() == Some(from)
            || self.pending.iter().any(|pending| pending.peer == from)
        {
            self.stats.out_of_order += 1;
        } else {
            self.stats.foreign += 1;
        }
    }

    /// When our Request to `peer` last ended without an attempt, if
    /// recently enough that its Accept may still arrive: within its
    /// holder's whole [`REQUEST_TIMEOUT_MS`].
    fn withdrawn_at(&self, peer: PublicKey, now_ms: u64) -> Option<u64> {
        self.withdrawn
            .iter()
            .find(|(key, at)| *key == peer && now_ms < at + REQUEST_TIMEOUT_MS)
            .map(|(_, at)| *at)
    }

    fn note_withdrawn(&mut self, peer: PublicKey, now_ms: u64) {
        self.withdrawn
            .retain(|(key, at)| *key != peer && now_ms < at + REQUEST_TIMEOUT_MS);
        if self.withdrawn.len() >= MAX_WITHDRAWN {
            self.withdrawn.pop_front();
        }
        self.withdrawn.push_back((peer, now_ms));
    }

    fn outgoing_peer(&self) -> Option<PublicKey> {
        self.outgoing.map(|outgoing| outgoing.peer)
    }

    fn send(&mut self, to: Option<PublicKey>, message: MeetMessage<'_>) {
        let last = matches!(message, MeetMessage::End { .. });
        self.actions.push_back(MeetAction::Send {
            to,
            frame: message.encode(),
            last,
        });
    }

    fn send_end(&mut self, to: PublicKey, reason: EndReason) {
        self.send(Some(to), MeetMessage::End { reason });
    }

    fn changed(&mut self) {
        if self.actions.back() != Some(&MeetAction::Changed) {
            self.actions.push_back(MeetAction::Changed);
        }
    }

    /// Hellos go out while listed and no attempt is in progress; being
    /// asked or asking does not stop them.
    fn hello_live(&self) -> bool {
        self.session.is_some() && matches!(self.attempt, Attempt::Idle)
    }

    fn hello_due(&self, now_ms: u64) -> bool {
        self.hello_live() && now_ms >= self.next_hello
    }

    /// Our nonce for asking `peer`: fixed for this session key and `peer`,
    /// so every Request to `peer` under it carries the same commitment and
    /// any Accept of one matches the Reveal. It is revealed only once an
    /// attempt begins, and an attempt spends the key.
    fn ask_nonce(&self, peer: &PublicKey) -> [u8; NONCE_LEN] {
        let session = self
            .session
            .as_ref()
            .expect("asks happen only under a session");
        let block = SoftwareSha256.hmac(&session.seed, &[NONCE_LABEL, &peer.0]);
        let mut out = [0u8; NONCE_LEN];
        out.copy_from_slice(&block[..NONCE_LEN]);
        out
    }

    fn draw<const N: usize>(&mut self) -> [u8; N] {
        let session = self
            .session
            .as_mut()
            .expect("draws happen only under a session");
        let counter = session.draws.to_be_bytes();
        session.draws += 1;
        let block = SoftwareSha256.hmac(&session.seed, &[DRAW_LABEL, &counter]);
        let mut out = [0u8; N];
        out.copy_from_slice(&block[..N]);
        out
    }

    /// A draw in `0..bound`, or 0 when `bound` is 0.
    fn draw_below(&mut self, bound: u64) -> u64 {
        if bound == 0 {
            return 0;
        }
        u64::from_be_bytes(self.draw()) % bound
    }
}

/// When `row` ages out: after `lifetime` of silence, but never while a
/// Request from it is pending.
fn row_expiry(row: &NearbyRow, pending: &[Pending], lifetime: u64) -> u64 {
    let heard = row.last_heard_ms + lifetime;
    pending
        .iter()
        .find(|pending| pending.peer == row.key)
        .map_or(heard, |pending| heard.max(pending.since + PENDING_LAPSE_MS))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{NodeCapabilities, NodeRole};

    /// The colors `test-vectors.md` gives for the exchange's session keys.
    #[test]
    fn session_colors_match_the_spec() {
        assert_eq!(SESSION_COLORS[0], 0xEC8DAB);
        assert_eq!(SESSION_COLORS[61], 0xD0A84B);
        assert_eq!(SESSION_COLORS[64], 0xCBAA4B);
        assert_eq!(SESSION_COLORS[119], 0x53C69E);
        assert_eq!(SESSION_COLORS[128], 0x3DC6B1);
        assert_eq!(SESSION_COLORS[192], 0x90AAFA);
    }
    use alloc::string::String;
    use core::pin::pin;
    use core::task::{Context, Poll, Waker};
    use umsh_crypto::NodeIdentity;
    use umsh_crypto::software::SoftwareIdentity;

    const PAGER: u16 = 0x0101;
    const INTERVAL: u64 = 10_000;

    fn ready<F: Future>(future: F) -> F::Output {
        let mut context = Context::from_waker(Waker::noop());
        match pin!(future).poll(&mut context) {
            Poll::Ready(value) => value,
            Poll::Pending => panic!("software signing never waits"),
        }
    }

    fn identity_payload(signer: &SoftwareIdentity, name: &str, sign: bool) -> Vec<u8> {
        let payload = NodeIdentityPayload {
            role: NodeRole::Chat,
            capabilities: NodeCapabilities::TEXT_MESSAGES,
            name: Some(String::from(name)),
            location: None,
            altitude_m: None,
            timestamp: None,
            supported_regions: None,
            nonce: None,
            signature: None,
        };
        let mut buf = [0u8; 128];
        if !sign {
            let len = payload.encode(&mut buf).unwrap();
            return buf[..len].to_vec();
        }
        let len = payload.encode_for_signing(&mut buf).unwrap();
        let signature = ready(signer.sign(&buf[..len])).unwrap();
        let mut out = buf[..len].to_vec();
        out.extend_from_slice(&signature);
        out
    }

    struct Device {
        long_term: SoftwareIdentity,
        identity: Vec<u8>,
        meet: Meet,
        sessions: u8,
        tag: u8,
    }

    const NAMES: [&str; 5] = ["Ana", "Ben", "Cam", "Dee", "Eve"];

    impl Device {
        fn new(tag: u8, model: u16) -> Self {
            let long_term = SoftwareIdentity::from_secret_bytes(&[tag; 32]);
            let name = NAMES[usize::from(tag - 1) % NAMES.len()];
            let identity = identity_payload(&long_term, name, true);
            let mut device = Self {
                meet: Meet::new(*long_term.public_key(), model, INTERVAL),
                long_term,
                identity,
                sessions: 0,
                tag,
            };
            device.renew(0);
            device
        }

        /// A key never used before, the way the node draws one per attempt.
        fn renew(&mut self, now: u64) -> PublicKey {
            self.sessions += 1;
            let secret = SoftwareSha256.hash(&[b"session", &[self.tag, self.sessions]]);
            let key = *SoftwareIdentity::from_secret_bytes(&secret).public_key();
            self.meet
                .start(now, key, SoftwareSha256.hash(&[b"seed", &secret]));
            key
        }

        fn key(&self) -> PublicKey {
            self.meet.session_key().unwrap()
        }

        fn phase(&self) -> MeetPhase {
            self.meet.stage().phase
        }

        fn asking(&self) -> Option<PublicKey> {
            self.meet.stage().asking
        }

        fn pending(&self) -> Vec<PublicKey> {
            self.meet.pending().collect()
        }

        fn listed(&self, key: PublicKey) -> bool {
            self.meet.rows().iter().any(|row| row.key == key)
        }

        fn same(&mut self, now: u64) -> bool {
            self.meet.same(now, &self.identity)
        }

        fn drain(&mut self) -> Vec<MeetAction> {
            core::iter::from_fn(|| self.meet.poll_action()).collect()
        }

        fn sends(&mut self) -> Vec<(Option<PublicKey>, Vec<u8>)> {
            self.drain()
                .into_iter()
                .filter_map(|action| match action {
                    MeetAction::Send { to, frame, .. } => Some((to, frame)),
                    _ => None,
                })
                .collect()
        }

        /// Every End queued, in order, with where it goes.
        fn ends(&mut self) -> Vec<(PublicKey, EndReason)> {
            self.sends()
                .into_iter()
                .filter_map(|(to, frame)| match MeetMessage::parse(&frame[1..]) {
                    Ok(MeetMessage::End { reason }) => Some((to.unwrap(), reason)),
                    _ => None,
                })
                .collect()
        }
    }

    /// Carry every frame queued on `from` to each of `to` it is addressed
    /// to (broadcasts to all), and return the rest of its actions.
    fn deliver_to_all(now: u64, from: &mut Device, to: &mut [&mut Device]) -> Vec<MeetAction> {
        let source = from.key();
        let mut other = Vec::new();
        for action in from.drain() {
            match action {
                MeetAction::Send { to: dst, frame, .. } => {
                    for device in to.iter_mut() {
                        if dst.is_none() || dst == device.meet.session_key() {
                            device
                                .meet
                                .hear(now, source, dst.is_none(), Some(-40), &frame[1..]);
                        }
                    }
                }
                action => other.push(action),
            }
        }
        other
    }

    /// Carry every frame queued on `from` to `to` (broadcasts too).
    fn deliver(now: u64, from: &mut Device, to: &mut Device) -> Vec<MeetAction> {
        deliver_to_all(now, from, &mut [to])
    }

    fn listed_pair() -> (Device, Device) {
        let mut ana = Device::new(1, PAGER);
        let mut ben = Device::new(2, 0x0102);
        deliver(0, &mut ana, &mut ben);
        deliver(0, &mut ben, &mut ana);
        (ana, ben)
    }

    /// `N` devices of different models, each listing every other, with
    /// nothing queued.
    fn group<const N: usize>() -> [Device; N] {
        let mut devices: [Device; N] =
            core::array::from_fn(|i| Device::new(i as u8 + 1, 0x0100 + i as u16));
        for i in 0..N {
            let (before, rest) = devices.split_at_mut(i);
            let (from, after) = rest.split_first_mut().unwrap();
            let mut others: Vec<&mut Device> = before.iter_mut().chain(after).collect();
            deliver_to_all(0, from, &mut others);
        }
        for device in &mut devices {
            device.drain();
        }
        devices
    }

    fn exchange_to_code(ana: &mut Device, ben: &mut Device) -> u32 {
        assert!(ana.meet.ask(1_000, ben.key()));
        deliver(1_000, ana, ben);
        assert_eq!(ben.pending(), vec![ana.key()]);
        assert!(ben.meet.ask(2_000, ana.key()));
        deliver(2_000, ben, ana);
        deliver(2_000, ana, ben);
        let MeetPhase::Comparing { code: a, .. } = ana.phase() else {
            panic!("asker shows no code: {:?}", ana.meet.stage());
        };
        let MeetPhase::Comparing { code: b, .. } = ben.phase() else {
            panic!("asked side shows no code: {:?}", ben.meet.stage());
        };
        assert_eq!(a, b);
        a
    }

    fn exchanged(actions: &[MeetAction]) -> Option<&Exchanged> {
        actions.iter().find_map(|action| match action {
            MeetAction::Exchanged(done) => Some(done),
            _ => None,
        })
    }

    fn ask_ended(actions: &[MeetAction]) -> Option<(PublicKey, EndReason)> {
        actions.iter().find_map(|action| match action {
            MeetAction::AskEnded { peer, reason } => Some((*peer, *reason)),
            _ => None,
        })
    }

    fn sent_end(device: &mut Device) -> Option<EndReason> {
        device.ends().first().map(|(_, reason)| *reason)
    }

    fn request_frame() -> Vec<u8> {
        MeetMessage::Request {
            commitment: [0x5A; 32],
        }
        .encode()
    }

    #[test]
    fn every_kind_round_trips() {
        let signer = SoftwareIdentity::from_secret_bytes(&[9; 32]);
        let payload = identity_payload(&signer, "Ana", true);
        let messages = [
            MeetMessage::Hello { model: 0x1234 },
            MeetMessage::Request {
                commitment: [7; 32],
            },
            MeetMessage::Accept { nonce: [1; 16] },
            MeetMessage::Reveal { nonce: [2; 16] },
            MeetMessage::End {
                reason: EndReason::Busy,
            },
        ];
        for message in messages {
            let frame = message.encode();
            assert_eq!(frame[0], PayloadType::Meet as u8);
            assert_eq!(MeetMessage::parse(&frame[1..]), Ok(message));
        }
        let frame = encode_identity(signer.public_key(), &payload);
        let Ok(MeetMessage::Identity(body)) = MeetMessage::parse(&frame[1..]) else {
            panic!("identity did not parse");
        };
        assert!(body.signed);
        assert_eq!(body.key, *signer.public_key());
        assert_eq!(body.payload, &payload[..]);
        assert_eq!(body.identity.name.as_deref(), Some("Ana"));
    }

    #[test]
    fn lengths_are_exact() {
        for message in [
            MeetMessage::Hello { model: 1 },
            MeetMessage::Request {
                commitment: [0; 32],
            },
            MeetMessage::Accept { nonce: [0; 16] },
            MeetMessage::Reveal { nonce: [0; 16] },
            MeetMessage::End {
                reason: EndReason::Left,
            },
        ] {
            let frame = message.encode();
            let mut long = frame.clone();
            long.push(0);
            assert_eq!(MeetMessage::parse(&long[1..]), Err(MeetParseError::Length));
            assert_eq!(
                MeetMessage::parse(&frame[1..frame.len() - 1]),
                Err(MeetParseError::Length)
            );
        }
        assert_eq!(MeetMessage::parse(&[]), Err(MeetParseError::Truncated));
        assert_eq!(
            MeetMessage::parse(&[2, 0, 0, 1]),
            Err(MeetParseError::Version(2))
        );
        assert_eq!(MeetMessage::parse(&[1, 6]), Err(MeetParseError::Kind(6)));
    }

    #[test]
    fn an_unknown_end_reason_still_decodes() {
        assert_eq!(
            MeetMessage::parse(&[1, 5, 200]),
            Ok(MeetMessage::End {
                reason: EndReason::Unknown(200)
            })
        );
    }

    #[test]
    fn identity_signature_is_optional_but_never_partial() {
        let signer = SoftwareIdentity::from_secret_bytes(&[9; 32]);
        let key = signer.public_key();

        let unsigned = identity_payload(&signer, "Ana", false);
        let frame = encode_identity(key, &unsigned);
        let Ok(MeetMessage::Identity(body)) = MeetMessage::parse(&frame[1..]) else {
            panic!("unsigned identity did not parse");
        };
        assert!(!body.signed);

        // A terminator with nothing after it is not the same as no
        // terminator.
        let mut marker_only = unsigned.clone();
        marker_only.push(0xFF);
        let frame = encode_identity(key, &marker_only);
        assert_eq!(
            MeetMessage::parse(&frame[1..]),
            Err(MeetParseError::Identity)
        );

        let signed = identity_payload(&signer, "Ana", true);
        for cut in [1, 63] {
            let frame = encode_identity(key, &signed[..signed.len() - cut]);
            assert_eq!(
                MeetMessage::parse(&frame[1..]),
                Err(MeetParseError::Identity)
            );
        }
        let mut long = signed.clone();
        long.push(0);
        let frame = encode_identity(key, &long);
        assert_eq!(
            MeetMessage::parse(&frame[1..]),
            Err(MeetParseError::Identity)
        );

        // Signed by someone else.
        let other = SoftwareIdentity::from_secret_bytes(&[8; 32]);
        let frame = encode_identity(other.public_key(), &signed);
        assert_eq!(
            MeetMessage::parse(&frame[1..]),
            Err(MeetParseError::Identity)
        );
    }

    #[test]
    fn derivations_follow_the_spec_inputs() {
        let a = PublicKey([0xA1; 32]);
        let b = PublicKey([0xB2; 32]);
        let n_a = [0x11; 16];
        let n_b = [0x22; 16];
        let mut input = Vec::new();
        input.extend_from_slice(b"UMSH meet commit");
        input.extend_from_slice(&a.0);
        input.extend_from_slice(&b.0);
        input.extend_from_slice(&n_a);
        assert_eq!(commitment(&a, &b, &n_a), SoftwareSha256.hash(&[&input]));
        assert_ne!(commitment(&a, &b, &n_a), commitment(&b, &a, &n_a));
        assert!(code(&a, &b, &n_a, &n_b) < CODE_MODULUS);
        assert_ne!(code(&a, &b, &n_a, &n_b), code(&a, &b, &n_b, &n_a));
        assert!(hues_close(250, 10));
        assert!(hues_close(10, 34));
        assert!(!hues_close(10, 35));
    }

    /// test-vectors.md, Example 9.
    #[test]
    fn spec_vectors() {
        fn hex(text: &str) -> Vec<u8> {
            let digits: Vec<u8> = text.bytes().filter(u8::is_ascii_hexdigit).collect();
            digits
                .chunks(2)
                .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect()
        }
        let key = |text| PublicKey(hex(text).try_into().unwrap());
        let s_a =
            key("ED54 A59F B1AC 3A51 2393 5136 2941 B868 E85A 60E3 D7B2 485D 8288 21DC 7A69 C279");
        let s_b =
            key("6C28 FD05 8C18 C88C 6CCE 2AF9 81D2 D11C 851B 123E D5B6 9B78 7677 3ED0 99EA 3F83");
        let n_a: [u8; 16] = core::array::from_fn(|i| i as u8);
        let n_b: [u8; 16] = core::array::from_fn(|i| 0x10 + i as u8);
        let c_a = commitment(&s_a, &s_b, &n_a);
        assert_eq!(
            c_a.to_vec(),
            hex("B0B0 5CA5 750B 0DC9 02D5 E7B8 66DC 81D6 3DDE 8BDD 70E0 1A0F 8B50 BF5F FA66 9E7D")
        );
        assert_eq!(code(&s_a, &s_b, &n_a, &n_b), 76_952);
        assert_eq!(session_hue(&s_a), 61);
        assert_eq!(session_hue(&s_b), 119);
        assert_eq!(
            MeetMessage::Hello { model: 9 }.encode(),
            hex("0A 01 00 00 09")
        );
        let mut request = hex("0A 01 01");
        request.extend_from_slice(&c_a);
        assert_eq!(MeetMessage::Request { commitment: c_a }.encode(), request);
    }

    #[test]
    fn hellos_list_each_other_and_carry_nothing_but_the_model() {
        let mut ana = Device::new(1, PAGER);
        let hello = ana.sends();
        assert_eq!(hello.len(), 1);
        assert_eq!(hello[0].0, None);
        assert_eq!(
            MeetMessage::parse(&hello[0].1[1..]),
            Ok(MeetMessage::Hello { model: PAGER })
        );
        let (ana, ben) = listed_pair();
        assert_eq!(ana.meet.rows().len(), 1);
        assert_eq!(ana.meet.rows()[0].key, ben.key());
        assert_eq!(ana.meet.rows()[0].model, 0x0102);
        assert_eq!(ben.meet.rows()[0].hue, session_hue(&ana.key()));
    }

    #[test]
    fn a_new_key_is_answered_within_two_seconds() {
        let mut ana = Device::new(1, PAGER);
        ana.drain();
        let mut ben = Device::new(2, 0x0102);
        deliver(0, &mut ben, &mut ana);
        ana.drain();
        let at = ana.meet.deadline().unwrap();
        assert!((500..=2_000).contains(&at), "{at}");
        ana.meet.tick(at);
        assert_eq!(ana.sends().len(), 1);
        // Then back to the periodic cadence.
        let next = ana.meet.deadline().unwrap();
        assert!((at + INTERVAL * 3 / 4..at + INTERVAL * 5 / 4).contains(&next));
    }

    #[test]
    fn rows_age_out_after_three_intervals() {
        let (mut ana, _) = listed_pair();
        ana.meet.tick(INTERVAL * 3 - 1);
        assert_eq!(ana.meet.rows().len(), 1);
        ana.meet.tick(INTERVAL * 3);
        assert!(ana.meet.rows().is_empty());
    }

    #[test]
    fn contacts_cross_only_after_each_holders_same() {
        let (mut ana, mut ben) = listed_pair();
        exchange_to_code(&mut ana, &mut ben);

        assert!(ben.same(3_000));
        let identity = ben.sends();
        assert_eq!(identity.len(), 1);
        ana.meet
            .hear(3_000, ben.key(), false, None, &identity[0].1[1..]);
        // Ana's holder hasn't decided: nothing is handed over yet.
        assert!(exchanged(&ana.drain()).is_none());

        assert!(ana.same(4_000));
        let done = ana.drain();
        let theirs = exchanged(&done).expect("ana completes on her own Same");
        assert_eq!(theirs.key, *ben.long_term.public_key());
        assert_eq!(theirs.identity.name.as_deref(), Some("Ben"));
        assert!(theirs.signed);
        assert_eq!(ana.phase(), MeetPhase::Exchanged);

        let identity: Vec<_> = done
            .into_iter()
            .filter_map(|action| match action {
                MeetAction::Send { frame, .. } => Some(frame),
                _ => None,
            })
            .collect();
        ben.meet
            .hear(4_000, ana.key(), false, None, &identity[0][1..]);
        let done = ben.drain();
        assert_eq!(exchanged(&done).unwrap().key, *ana.long_term.public_key());
    }

    #[test]
    fn nothing_long_term_is_sent_before_same() {
        let (mut ana, mut ben) = listed_pair();
        let ana_key = ana.long_term.public_key().0;
        let mut frames = Vec::new();
        assert!(ana.meet.ask(1_000, ben.key()));
        frames.extend(ana.sends());
        ben.meet
            .hear(1_000, ana.key(), false, None, &frames[0].1[1..]);
        ben.drain();
        assert!(ben.meet.ask(2_000, ana.key()));
        let accept = ben.sends();
        ana.meet
            .hear(2_000, ben.key(), false, None, &accept[0].1[1..]);
        frames.extend(ana.sends());
        for (_, frame) in &frames {
            assert!(!frame.windows(32).any(|window| window == ana_key));
        }
    }

    #[test]
    fn different_discards_what_arrived() {
        let (mut ana, mut ben) = listed_pair();
        exchange_to_code(&mut ana, &mut ben);
        ben.same(3_000);
        deliver(3_000, &mut ben, &mut ana);
        assert!(ana.meet.different(4_000));
        let actions = ana.drain();
        assert!(exchanged(&actions).is_none());
        assert_eq!(ana.phase(), MeetPhase::Ended(EndReason::Different));
        let end = actions.iter().find_map(|action| match action {
            MeetAction::Send { frame, .. } => Some(frame.clone()),
            _ => None,
        });
        ben.meet
            .hear(4_000, ana.key(), false, None, &end.unwrap()[1..]);
        assert_eq!(ben.phase(), MeetPhase::Ended(EndReason::Different));
    }

    /// Declining, withdrawing and a Request timing out each leave both
    /// session keys in use: no attempt began.
    #[test]
    fn the_key_is_kept_across_decline_withdraw_and_timeout() {
        // Decline.
        let (mut ana, mut ben) = listed_pair();
        let (ana_key, ben_key) = (ana.key(), ben.key());
        ana.meet.ask(1_000, ben_key);
        deliver(1_000, &mut ana, &mut ben);
        assert!(ben.meet.decline(2_000, ana_key));
        assert_eq!(ben.phase(), MeetPhase::Idle);
        assert!(ben.pending().is_empty());
        let actions = deliver(2_000, &mut ben, &mut ana);
        assert_eq!(ask_ended(&actions), None);
        let actions = ana.drain();
        assert_eq!(ask_ended(&actions), Some((ben_key, EndReason::NotNow)));
        assert_eq!(
            ana.meet.stage(),
            MeetStage {
                phase: MeetPhase::Idle,
                asking: None,
            }
        );
        // Not now leaves the row: the holder may ask again later.
        assert!(ana.listed(ben_key));
        assert_eq!((ana.key(), ben.key()), (ana_key, ben_key));

        // Withdraw.
        let (mut ana, mut ben) = listed_pair();
        let (ana_key, ben_key) = (ana.key(), ben.key());
        ana.meet.ask(1_000, ben_key);
        deliver(1_000, &mut ana, &mut ben);
        assert!(ana.meet.withdraw(2_000));
        assert_eq!(ana.meet.stage().asking, None);
        assert_eq!(ana.ends(), vec![(ben_key, EndReason::Left)]);
        assert_eq!((ana.key(), ben.key()), (ana_key, ben_key));
        assert_eq!(ana.phase(), MeetPhase::Idle);

        // The Request times out.
        let (mut ana, ben) = listed_pair();
        ana.meet.ask(1_000, ben.key());
        ana.drain();
        assert!(ana.meet.deadline().unwrap() <= 1_000 + REQUEST_TIMEOUT_MS);
        ana.meet.tick(1_000 + REQUEST_TIMEOUT_MS - 1);
        assert_eq!(ana.asking(), Some(ben.key()));
        ana.meet.tick(1_000 + REQUEST_TIMEOUT_MS);
        let actions = ana.drain();
        assert_eq!(ask_ended(&actions), Some((ben.key(), EndReason::TimedOut)));
        assert_eq!(
            ana.meet.stage(),
            MeetStage {
                phase: MeetPhase::Idle,
                asking: None,
            }
        );
        assert!(actions.iter().any(|action| matches!(
            action,
            MeetAction::Send { to: Some(to), frame, last: true }
                if *to == ben.key()
                    && MeetMessage::parse(&frame[1..])
                        == Ok(MeetMessage::End { reason: EndReason::TimedOut })
        )));
    }

    #[test]
    fn two_requests_pend_at_once() {
        let [mut ana, mut ben, mut cam] = group::<3>();
        assert!(ben.meet.ask(1_000, ana.key()));
        deliver(1_000, &mut ben, &mut ana);
        assert!(cam.meet.ask(1_100, ana.key()));
        deliver(1_100, &mut cam, &mut ana);
        assert_eq!(ana.pending(), vec![ben.key(), cam.key()]);
        assert_eq!(ana.phase(), MeetPhase::Idle);
        // Being asked sends nothing.
        assert!(ana.sends().is_empty());
        // A repeat replaces the earlier one and keeps its place.
        assert!(ben.meet.withdraw(1_200));
        ben.drain();
        assert!(ben.meet.ask(1_200 + REASK_HOLDOFF_MS, ana.key()));
        deliver(1_200 + REASK_HOLDOFF_MS, &mut ben, &mut ana);
        assert_eq!(ana.pending(), vec![ben.key(), cam.key()]);
        assert_eq!(ana.meet.stats().pending_replaced, 1);
    }

    #[test]
    fn hellos_continue_while_asked_or_asking() {
        let [mut ana, mut ben, cam] = group::<3>();
        ben.meet.ask(1_000, ana.key());
        deliver(1_000, &mut ben, &mut ana);
        assert!(ana.meet.ask(1_000, cam.key()));
        ana.drain();
        assert_eq!(ana.pending(), vec![ben.key()]);
        assert_eq!(ana.asking(), Some(cam.key()));
        let at = ana.meet.deadline().unwrap();
        assert!(at <= INTERVAL * 2);
        ana.meet.tick(at);
        assert!(ana.sends().iter().any(|(to, _)| to.is_none()));
    }

    #[test]
    fn accepting_one_of_several_tells_the_rest_busy() {
        let [mut ana, mut ben, mut cam, mut dee] = group::<4>();
        ben.meet.ask(1_000, ana.key());
        deliver(1_000, &mut ben, &mut ana);
        cam.meet.ask(1_000, ana.key());
        deliver(1_000, &mut cam, &mut ana);
        assert!(ana.meet.ask(1_500, dee.key()));
        deliver(1_500, &mut ana, &mut dee);
        assert_eq!(dee.pending(), vec![ana.key()]);

        assert!(ana.meet.ask(2_000, cam.key()));
        let sends = ana.sends();
        let kinds: Vec<_> = sends
            .iter()
            .map(|(to, frame)| (to.unwrap(), MeetMessage::parse(&frame[1..]).unwrap()))
            .collect();
        assert!(matches!(kinds[0], (to, MeetMessage::Accept { .. }) if to == cam.key()));
        assert_eq!(kinds.len(), 3);
        assert!(kinds[1..].contains(&(
            dee.key(),
            MeetMessage::End {
                reason: EndReason::Left
            }
        )));
        assert!(kinds[1..].contains(&(
            ben.key(),
            MeetMessage::End {
                reason: EndReason::Busy
            }
        )));
        assert!(ana.pending().is_empty());
        assert_eq!(ana.asking(), None);
        assert!(matches!(ana.phase(), MeetPhase::Accepted { peer } if peer == cam.key()));

        for (to, frame) in sends {
            for device in [&mut ben, &mut cam, &mut dee] {
                if Some(device.key()) == to {
                    device.meet.hear(2_000, ana.key(), false, None, &frame[1..]);
                }
            }
        }
        assert_eq!(ask_ended(&ben.drain()), Some((ana.key(), EndReason::Busy)));
        assert!(!ben.listed(ana.key()));
        assert!(dee.pending().is_empty());
        assert!(matches!(cam.phase(), MeetPhase::Comparing { .. }));
    }

    #[test]
    fn crossed_requests_resolve_either_way() {
        for swap in [false, true] {
            let (mut ana, mut ben) = listed_pair();
            let (first, second) = if swap {
                (&mut ben, &mut ana)
            } else {
                (&mut ana, &mut ben)
            };
            let first_key = first.key();
            let second_key = second.key();
            assert!(first.meet.ask(1_000, second_key));
            assert!(second.meet.ask(1_000, first_key));
            let a = first.sends();
            let b = second.sends();
            first
                .meet
                .hear(1_100, second_key, false, None, &b[0].1[1..]);
            second
                .meet
                .hear(1_100, first_key, false, None, &a[0].1[1..]);
            // Exactly one side agrees, without asking its holder, and makes
            // no note; the other keeps its Request.
            let (higher, lower) = if first_key.0 > second_key.0 {
                (first, second)
            } else {
                (second, first)
            };
            assert!(matches!(higher.phase(), MeetPhase::Accepted { .. }));
            assert_eq!(lower.phase(), MeetPhase::Idle);
            assert_eq!(lower.asking(), Some(higher.key()));
            assert!(lower.pending().is_empty());
            assert!(higher.pending().is_empty());
            // No End reaches the new peer.
            let higher_sends = higher.drain();
            for action in &higher_sends {
                if let MeetAction::Send { frame, .. } = action {
                    assert!(!matches!(
                        MeetMessage::parse(&frame[1..]),
                        Ok(MeetMessage::End { .. })
                    ));
                }
            }
            for action in higher_sends {
                if let MeetAction::Send { to, frame, .. } = action {
                    assert_eq!(to, Some(lower.key()));
                    lower
                        .meet
                        .hear(1_200, higher.key(), false, None, &frame[1..]);
                }
            }
            let higher_key = higher.key();
            for (to, frame) in lower.sends() {
                assert_eq!(to, Some(higher_key));
                assert!(!matches!(
                    MeetMessage::parse(&frame[1..]),
                    Ok(MeetMessage::End { .. })
                ));
                higher
                    .meet
                    .hear(1_200, lower.key(), false, None, &frame[1..]);
            }
            assert!(matches!(lower.phase(), MeetPhase::Comparing { .. }));
            assert!(matches!(higher.phase(), MeetPhase::Comparing { .. }));
        }
    }

    /// Every Request to one device under one key carries the same
    /// commitment, so an Accept of an earlier one still matches the Reveal;
    /// one that crossed our withdrawal is told so.
    #[test]
    fn withdraw_then_reask_racing_an_old_accept() {
        // The Accept arrives inside the hold-off: told we left.
        let (mut ana, mut ben) = listed_pair();
        let ben_key = ben.key();
        assert!(ana.meet.ask(1_000, ben_key));
        let first = ana.sends();
        ben.meet
            .hear(1_000, ana.key(), false, None, &first[0].1[1..]);
        assert!(ben.meet.ask(2_000, ana.key()));
        let accept = ben.sends();
        assert!(ana.meet.withdraw(2_100));
        ana.drain();
        ana.meet
            .hear(2_200, ben_key, false, None, &accept[0].1[1..]);
        assert_eq!(ana.ends(), vec![(ben_key, EndReason::Left)]);
        assert_eq!(ana.phase(), MeetPhase::Idle);
        assert!(!ana.meet.ask(2_100 + REASK_HOLDOFF_MS - 1, ben_key));

        // The withdrawal is lost and the Accept arrives after a re-ask: the
        // attempt goes on as if the first Request had been accepted.
        let (mut ana, mut ben) = listed_pair();
        let ben_key = ben.key();
        assert!(ana.meet.ask(1_000, ben_key));
        let first = ana.sends();
        ben.meet
            .hear(1_000, ana.key(), false, None, &first[0].1[1..]);
        assert!(ana.meet.withdraw(1_500));
        ana.drain();
        assert!(ben.meet.ask(2_000, ana.key()));
        let accept = ben.sends();
        assert!(ana.meet.ask(1_500 + REASK_HOLDOFF_MS, ben_key));
        let second = ana.sends();
        assert_eq!(second[0].1, first[0].1);
        ana.meet.hear(
            1_500 + REASK_HOLDOFF_MS,
            ben_key,
            false,
            None,
            &accept[0].1[1..],
        );
        deliver(7_000, &mut ana, &mut ben);
        let MeetPhase::Comparing { code: a, .. } = ana.phase() else {
            panic!("asker shows no code");
        };
        let MeetPhase::Comparing { code: b, .. } = ben.phase() else {
            panic!("asked side shows no code: {:?}", ben.meet.stage());
        };
        assert_eq!(a, b);
    }

    #[test]
    fn a_pending_request_lapses_silently() {
        let (mut ana, mut ben) = listed_pair();
        ben.meet.ask(1_000, ana.key());
        deliver(1_000, &mut ben, &mut ana);
        ana.drain();
        ana.meet.tick(1_000 + PENDING_LAPSE_MS - 1);
        assert_eq!(ana.pending(), vec![ben.key()]);
        ana.meet.tick(1_000 + PENDING_LAPSE_MS);
        assert!(ana.pending().is_empty());
        assert!(ana.sends().iter().all(|(to, _)| to.is_none()));
        // The asker's own limit is later.
        assert_eq!(ben.asking(), Some(ana.key()));
    }

    #[test]
    fn an_end_left_clears_a_note() {
        let (mut ana, mut ben) = listed_pair();
        ben.meet.ask(1_000, ana.key());
        deliver(1_000, &mut ben, &mut ana);
        assert_eq!(ana.pending(), vec![ben.key()]);
        ben.meet.withdraw(2_000);
        deliver(2_000, &mut ben, &mut ana);
        assert!(ana.pending().is_empty());
        assert_eq!(ana.meet.stats().foreign, 0);
    }

    #[test]
    fn a_reask_after_decline_is_not_now_with_no_note() {
        let (mut ana, mut ben) = listed_pair();
        ben.meet.ask(1_000, ana.key());
        deliver(1_000, &mut ben, &mut ana);
        ana.meet.decline(2_000, ben.key());
        deliver(2_000, &mut ana, &mut ben);
        ben.drain();
        assert!(ben.meet.ask(10_000, ana.key()));
        deliver(10_000, &mut ben, &mut ana);
        assert!(ana.pending().is_empty());
        assert_eq!(ana.ends(), vec![(ben.key(), EndReason::NotNow)]);
    }

    #[test]
    fn a_pending_request_pins_its_row() {
        let (mut ana, mut ben) = listed_pair();
        ben.meet.ask(1_000, ana.key());
        deliver(1_000, &mut ben, &mut ana);
        let lifetime = INTERVAL * ROW_LIFETIME_INTERVALS;
        // Ben's Hellos stop reaching Ana; his row outlives its lifetime.
        let now = lifetime + 1;
        ana.meet.tick(now);
        assert!(ana.listed(ben.key()));
        assert!(ana.meet.deadline().unwrap() > now);
        ana.meet.tick(1_000 + PENDING_LAPSE_MS);
        assert!(ana.pending().is_empty());
        assert!(!ana.listed(ben.key()));
    }

    /// Requests from keys never heard hold at most [`MAX_UNHEARD_ROWS`]
    /// rows, evicting only rows that hold nothing and are not ours to
    /// answer for, and are never answered.
    #[test]
    fn a_request_flood_from_fresh_keys() {
        let (mut ana, ben) = listed_pair();
        assert!(ana.meet.ask(1_000, ben.key()));
        ana.drain();
        let request = request_frame();
        for n in 0..40u8 {
            ana.meet
                .hear(2_000, PublicKey([n; 32]), false, None, &request[1..]);
        }
        assert_eq!(ana.meet.rows().len(), 1 + MAX_UNHEARD_ROWS);
        assert!(ana.listed(ben.key()));
        assert_eq!(ana.pending().len(), MAX_UNHEARD_ROWS);
        assert_eq!(ana.meet.stats().rows_full, 40 - MAX_UNHEARD_ROWS as u32);
        assert!(ana.sends().is_empty());
        // A row a Request added shows no model until a Hello.
        assert_eq!(ana.meet.rows()[1].model, 0);

        // With every row taken by devices heard, the oldest idle one gives
        // way, but only so many do.
        let (mut ana, ben) = listed_pair();
        let hello = MeetMessage::Hello { model: 0x0200 }.encode();
        for n in 0..(MAX_ROWS as u8 - 1) {
            ana.meet
                .hear(1_000, PublicKey([0x80 + n; 32]), true, None, &hello[1..]);
        }
        assert_eq!(ana.meet.rows().len(), MAX_ROWS);
        ana.meet
            .hear(2_000, PublicKey([0xEE; 32]), false, None, &request[1..]);
        assert!(!ana.listed(ben.key()));
        assert!(ana.listed(PublicKey([0xEE; 32])));
        for n in 0..40u8 {
            ana.meet
                .hear(3_000, PublicKey([n; 32]), false, None, &request[1..]);
        }
        assert_eq!(ana.meet.rows().len(), MAX_ROWS);
        assert_eq!(
            ana.meet.rows().iter().filter(|row| row.model != 0).count(),
            MAX_ROWS - MAX_UNHEARD_ROWS
        );
        assert!(ana.listed(PublicKey([0xEE; 32])));
        assert_eq!(ana.pending().len(), MAX_UNHEARD_ROWS);
    }

    /// The lower key sets the higher key's crossed Request aside; that
    /// Request's withdrawal is not an answer to ours, which still reaches
    /// the higher key and can be accepted there.
    #[test]
    fn a_crossed_request_withdrawn_leaves_ours_standing() {
        let (mut ana, mut ben) = listed_pair();
        let (lower, higher) = if ana.key().0 < ben.key().0 {
            (&mut ana, &mut ben)
        } else {
            (&mut ben, &mut ana)
        };
        let (lower_key, higher_key) = (lower.key(), higher.key());
        assert!(lower.meet.ask(1_000, higher_key));
        let ours = lower.sends();
        assert!(higher.meet.ask(1_000, lower_key));
        deliver(1_100, higher, lower);
        assert!(lower.pending().is_empty());
        assert!(higher.meet.withdraw(1_200));
        deliver(1_200, higher, lower);
        assert_eq!(lower.asking(), Some(higher_key));
        assert!(lower.listed(higher_key));
        assert_eq!(ask_ended(&lower.drain()), None);

        // Ours arrives late, after a retry. Accepting a pending Request
        // needs no hold-off, though the higher key just withdrew its own.
        higher
            .meet
            .hear(1_500, lower_key, false, None, &ours[0].1[1..]);
        assert_eq!(higher.pending(), vec![lower_key]);
        assert!(higher.meet.ask(2_000, lower_key));
        deliver(2_000, higher, lower);
        deliver(2_000, lower, higher);
        let MeetPhase::Comparing { code: a, .. } = lower.phase() else {
            panic!("asker shows no code: {:?}", lower.meet.stage());
        };
        let MeetPhase::Comparing { code: b, .. } = higher.phase() else {
            panic!("asked side shows no code: {:?}", higher.meet.stage());
        };
        assert_eq!(a, b);

        // A second End(Left) is an answer: that Request was withdrawn.
        let (mut ana, mut ben) = listed_pair();
        let (lower, higher) = if ana.key().0 < ben.key().0 {
            (&mut ana, &mut ben)
        } else {
            (&mut ben, &mut ana)
        };
        let higher_key = higher.key();
        assert!(lower.meet.ask(1_000, higher_key));
        lower.drain();
        assert!(higher.meet.ask(1_000, lower.key()));
        deliver(1_100, higher, lower);
        let left = MeetMessage::End {
            reason: EndReason::Left,
        }
        .encode();
        lower.meet.hear(1_200, higher_key, false, None, &left[1..]);
        assert_eq!(lower.asking(), Some(higher_key));
        lower.meet.hear(1_300, higher_key, false, None, &left[1..]);
        assert_eq!(lower.asking(), None);
        assert_eq!(
            ask_ended(&lower.drain()),
            Some((higher_key, EndReason::Left))
        );
    }

    /// An Accept that crossed our withdrawal is told we left; its sender's
    /// key is then spent, so a Request it left pending here goes too.
    #[test]
    fn an_accept_after_our_withdrawal_drops_its_note() {
        let (mut ana, mut ben) = listed_pair();
        let (lower, higher) = if ana.key().0 < ben.key().0 {
            (&mut ana, &mut ben)
        } else {
            (&mut ben, &mut ana)
        };
        let (lower_key, higher_key) = (lower.key(), higher.key());
        assert!(higher.meet.ask(1_000, lower_key));
        let theirs = higher.sends();
        assert!(lower.meet.ask(1_000, higher_key));
        deliver(1_100, lower, higher);
        assert!(matches!(higher.phase(), MeetPhase::Accepted { .. }));
        let accept = higher.sends();
        assert!(lower.meet.withdraw(1_200));
        lower.drain();
        lower
            .meet
            .hear(1_300, higher_key, false, None, &theirs[0].1[1..]);
        assert_eq!(lower.pending(), vec![higher_key]);
        lower
            .meet
            .hear(1_400, higher_key, false, None, &accept[0].1[1..]);
        assert_eq!(lower.ends(), vec![(higher_key, EndReason::Left)]);
        assert!(lower.pending().is_empty());
        assert!(!lower.listed(higher_key));
        assert_eq!(lower.phase(), MeetPhase::Idle);
    }

    /// Every device whose Request we withdrew is held off, not only the
    /// last, and an Accept from any of them is told we left.
    #[test]
    fn each_withdrawn_device_is_held_off() {
        let [mut ana, mut ben, cam, dee] = group::<4>();
        assert!(ana.meet.ask(0, ben.key()));
        deliver(0, &mut ana, &mut ben);
        assert!(ben.meet.ask(500, ana.key()));
        let accept = ben.sends();
        assert!(ana.meet.ask(1_000, cam.key()));
        assert!(ana.meet.ask(2_000, dee.key()));
        ana.drain();
        assert!(!ana.meet.ask(3_000, ben.key()));
        assert_eq!(ana.asking(), Some(dee.key()));
        ana.meet
            .hear(3_000, ben.key(), false, None, &accept[0].1[1..]);
        assert_eq!(ana.ends(), vec![(ben.key(), EndReason::Left)]);
        assert_eq!(ana.phase(), MeetPhase::Idle);
        assert_eq!(ana.asking(), Some(dee.key()));
    }

    /// A declined key is told Not now again only while it is listed.
    #[test]
    fn a_declined_stranger_hears_nothing_more() {
        let (mut ana, _) = listed_pair();
        let stranger = PublicKey([0x77; 32]);
        let request = request_frame();
        ana.meet.hear(2_000, stranger, false, None, &request[1..]);
        assert!(ana.meet.decline(2_000, stranger));
        assert_eq!(ana.ends(), vec![(stranger, EndReason::NotNow)]);
        let gone = 2_000 + INTERVAL * ROW_LIFETIME_INTERVALS;
        ana.meet.tick(gone);
        assert!(!ana.listed(stranger));
        ana.drain();
        let foreign = ana.meet.stats().foreign;
        ana.meet.hear(gone, stranger, false, None, &request[1..]);
        assert!(ana.sends().is_empty());
        assert!(ana.pending().is_empty());
        assert_eq!(ana.meet.stats().foreign, foreign + 1);
    }

    #[test]
    fn closing_retires_everything() {
        let [mut ana, mut ben, mut cam, dee] = group::<4>();
        ben.meet.ask(1_000, ana.key());
        deliver(1_000, &mut ben, &mut ana);
        cam.meet.ask(1_000, ana.key());
        deliver(1_000, &mut cam, &mut ana);
        ana.meet.ask(1_500, dee.key());
        ana.drain();
        ana.meet.close(2_000);
        assert_eq!(ana.phase(), MeetPhase::Closed);
        let mut ends = ana.ends();
        ends.sort_by_key(|(to, _)| to.0);
        let mut expected = vec![
            (ben.key(), EndReason::Left),
            (cam.key(), EndReason::Left),
            (dee.key(), EndReason::Left),
        ];
        expected.sort_by_key(|(to, _)| to.0);
        assert_eq!(ends, expected);
    }

    #[test]
    fn a_request_during_an_exchange_is_busy() {
        let (mut ana, mut ben) = listed_pair();
        let mut cam = Device::new(3, PAGER);
        deliver(0, &mut cam, &mut ana);
        ana.drain();
        exchange_to_code(&mut ana, &mut ben);
        // Cam saw Ana's Hello before the exchange started.
        cam.meet.hear(
            0,
            ana.key(),
            true,
            None,
            &MeetMessage::Hello { model: PAGER }.encode()[1..],
        );
        cam.drain();
        assert!(cam.meet.ask(5_000, ana.key()));
        deliver(5_000, &mut cam, &mut ana);
        assert!(matches!(ana.phase(), MeetPhase::Comparing { .. }));
        assert_eq!(sent_end(&mut ana), Some(EndReason::Busy));
        // A key never listed hears nothing.
        let request = request_frame();
        ana.meet
            .hear(5_000, PublicKey([0x77; 32]), false, None, &request[1..]);
        assert!(ana.sends().is_empty());
        assert_eq!(ana.meet.stats().foreign, 1);
    }

    #[test]
    fn a_request_from_the_attempt_peer_stays_out_of_order() {
        let (mut ana, mut ben) = listed_pair();
        exchange_to_code(&mut ana, &mut ben);
        ana.drain();
        let request = request_frame();
        ana.meet.hear(3_000, ben.key(), false, None, &request[1..]);
        assert_eq!(ana.meet.stats().out_of_order, 1);
        assert!(ana.sends().is_empty());
        assert!(matches!(ana.phase(), MeetPhase::Comparing { .. }));
    }

    #[test]
    fn hellos_stop_during_an_exchange() {
        let (mut ana, mut ben) = listed_pair();
        exchange_to_code(&mut ana, &mut ben);
        ana.drain();
        ana.meet.tick(INTERVAL * 2);
        assert!(ana.sends().iter().all(|(to, _)| to.is_some()));
    }

    #[test]
    fn leaving_cancels_the_exchange() {
        let (mut ana, mut ben) = listed_pair();
        exchange_to_code(&mut ana, &mut ben);
        ana.meet.close(3_000);
        assert_eq!(ana.phase(), MeetPhase::Closed);
        deliver_raw(3_000, &mut ana, &mut ben);
        assert_eq!(ben.phase(), MeetPhase::Ended(EndReason::Left));
    }

    /// Like [`deliver`], for a sender that has already given up its key.
    fn deliver_raw(now: u64, from: &mut Device, to: &mut Device) {
        let source = to.phase().peer().expect("receiver is in an exchange");
        for (dst, frame) in from.sends() {
            assert_eq!(dst, to.meet.session_key());
            to.meet.hear(now, source, false, None, &frame[1..]);
        }
    }

    #[test]
    fn a_bad_reveal_fails_the_exchange() {
        let (mut ana, mut ben) = listed_pair();
        ana.meet.ask(1_000, ben.key());
        deliver(1_000, &mut ana, &mut ben);
        ben.meet.ask(2_000, ana.key());
        ben.drain();
        let reveal = MeetMessage::Reveal { nonce: [0; 16] }.encode();
        ben.meet.hear(2_100, ana.key(), false, None, &reveal[1..]);
        assert_eq!(ben.phase(), MeetPhase::Ended(EndReason::Failed));
        assert_eq!(sent_end(&mut ben), Some(EndReason::Failed));
    }

    #[test]
    fn a_bad_signature_inside_the_exchange_fails_it() {
        let (mut ana, mut ben) = listed_pair();
        exchange_to_code(&mut ana, &mut ben);
        ana.drain();
        let mut payload = identity_payload(&ben.long_term, "Ben", true);
        *payload.last_mut().unwrap() ^= 1;
        let frame = encode_identity(ben.long_term.public_key(), &payload);
        ana.meet.hear(3_000, ben.key(), false, None, &frame[1..]);
        assert_eq!(ana.phase(), MeetPhase::Ended(EndReason::Failed));
        assert_eq!(sent_end(&mut ana), Some(EndReason::Failed));
    }

    #[test]
    fn malformed_frames_are_fatal_inside_and_dropped_outside() {
        let (mut ana, ben) = listed_pair();
        let mut hello = MeetMessage::Hello { model: PAGER }.encode();
        hello.push(0);
        ana.meet.hear(500, ben.key(), true, None, &hello[1..]);
        assert_eq!(ana.meet.stats().malformed, 1);
        assert_eq!(ana.phase(), MeetPhase::Idle);
        // A newer version outside a session: not listed, never answered.
        ana.meet
            .hear(500, PublicKey([5; 32]), true, None, &[2, 0, 0, 1]);
        assert_eq!(ana.meet.rows().len(), 1);
        assert!(ana.sends().is_empty());

        // From the device we asked, or one that asked us, it is dropped.
        ana.meet.ask(600, ben.key());
        ana.drain();
        ana.meet.hear(700, ben.key(), false, None, &[2, 5, 0]);
        assert_eq!(ana.meet.stats().malformed, 3);
        assert_eq!(ana.asking(), Some(ben.key()));
        assert!(ana.sends().is_empty());
        ana.meet.withdraw(800);
        ana.drain();

        let (mut ana, mut ben) = listed_pair();
        exchange_to_code(&mut ana, &mut ben);
        ana.drain();
        ana.meet.hear(3_000, ben.key(), false, None, &[2, 5, 0]);
        assert_eq!(ana.phase(), MeetPhase::Ended(EndReason::Failed));
    }

    #[test]
    fn an_early_identity_is_dropped() {
        let (mut ana, mut ben) = listed_pair();
        ana.meet.ask(1_000, ben.key());
        deliver(1_000, &mut ana, &mut ben);
        ben.meet.ask(2_000, ana.key());
        ben.drain();
        let frame = encode_identity(
            ben.long_term.public_key(),
            &identity_payload(&ben.long_term, "Ben", true),
        );
        ana.meet.hear(2_000, ben.key(), false, None, &frame[1..]);
        assert_eq!(ana.meet.stats().out_of_order, 1);
        assert_eq!(ana.asking(), Some(ben.key()));
    }

    #[test]
    fn an_identity_with_the_receivers_own_key_is_dropped() {
        let (mut ana, mut ben) = listed_pair();
        exchange_to_code(&mut ana, &mut ben);
        ana.same(3_000);
        ana.drain();
        let frame = encode_identity(
            ana.long_term.public_key(),
            &identity_payload(&ana.long_term, "Ana", true),
        );
        ana.meet.hear(3_000, ben.key(), false, None, &frame[1..]);
        assert_eq!(ana.meet.stats().own_key, 1);
        assert!(exchanged(&ana.drain()).is_none());
    }

    #[test]
    fn each_attempt_step_times_out() {
        // Accept→Reveal.
        let (mut ana, mut ben) = listed_pair();
        ana.meet.ask(1_000, ben.key());
        deliver(1_000, &mut ana, &mut ben);
        ben.meet.ask(2_000, ana.key());
        ben.drain();
        ben.meet.tick(2_000 + REVEAL_TIMEOUT_MS - 1);
        assert!(matches!(ben.phase(), MeetPhase::Accepted { .. }));
        ben.meet.tick(2_000 + REVEAL_TIMEOUT_MS);
        assert_eq!(ben.phase(), MeetPhase::Ended(EndReason::TimedOut));

        // Compare idle.
        let (mut ana, mut ben) = listed_pair();
        exchange_to_code(&mut ana, &mut ben);
        ana.meet.tick(2_000 + COMPARE_TIMEOUT_MS - 1);
        assert!(matches!(ana.phase(), MeetPhase::Comparing { .. }));
        ana.meet.tick(2_000 + COMPARE_TIMEOUT_MS);
        assert_eq!(ana.phase(), MeetPhase::Ended(EndReason::TimedOut));

        // Own Identity→theirs, counted from the Same.
        let (mut ana, mut ben) = listed_pair();
        exchange_to_code(&mut ana, &mut ben);
        ana.same(10_000);
        ana.meet.tick(10_000 + IDENTITY_TIMEOUT_MS - 1);
        assert!(matches!(
            ana.phase(),
            MeetPhase::Comparing { sent: true, .. }
        ));
        ana.meet.tick(10_000 + IDENTITY_TIMEOUT_MS);
        assert_eq!(ana.phase(), MeetPhase::Ended(EndReason::TimedOut));
    }

    #[test]
    fn an_ended_session_takes_no_new_request_until_renewed() {
        let (mut ana, mut ben) = listed_pair();
        exchange_to_code(&mut ana, &mut ben);
        ana.meet.different(3_000);
        deliver(3_000, &mut ana, &mut ben);
        let mut cam = Device::new(3, 0x0103);
        deliver(3_000, &mut cam, &mut ana);
        ana.drain();
        assert!(!ana.meet.ask(4_000, cam.key()));

        let old = ana.key();
        let fresh = ana.renew(5_000);
        assert_ne!(old, fresh);
        assert_eq!(ana.phase(), MeetPhase::Idle);
        // A fresh session announces itself at once.
        assert_eq!(ana.sends().iter().filter(|(to, _)| to.is_none()).count(), 1);
    }

    /// Two same-model sessions whose hues collide, the lower first.
    fn colliding_keys() -> (PublicKey, PublicKey) {
        let mut keys = Vec::new();
        for n in 0..=255u8 {
            let key = *SoftwareIdentity::from_secret_bytes(&[n; 32]).public_key();
            keys.push(key);
        }
        keys.iter()
            .flat_map(|a| keys.iter().map(move |b| (*a, *b)))
            .find(|(a, b)| a.0 < b.0 && hues_close(session_hue(a), session_hue(b)))
            .expect("some pair collides")
    }

    fn renews(meet: &mut Meet) -> usize {
        core::iter::from_fn(|| meet.poll_action())
            .filter(|action| *action == MeetAction::Renew)
            .count()
    }

    #[test]
    fn the_lower_of_two_alike_colors_renews() {
        let (low, high) = colliding_keys();
        let mut meet_low = Meet::new(PublicKey([1; 32]), PAGER, INTERVAL);
        meet_low.start(0, low, [1; 32]);
        let mut meet_high = Meet::new(PublicKey([2; 32]), PAGER, INTERVAL);
        meet_high.start(0, high, [2; 32]);
        let hello = MeetMessage::Hello { model: PAGER }.encode();
        meet_low.hear(0, high, true, None, &hello[1..]);
        meet_high.hear(0, low, true, None, &hello[1..]);
        assert_eq!(renews(&mut meet_low), 1);
        assert_eq!(renews(&mut meet_high), 0);
        // A different model never collides.
        let mut meet_other = Meet::new(PublicKey([3; 32]), 0x0102, INTERVAL);
        meet_other.start(0, low, [3; 32]);
        meet_other.hear(0, high, true, None, &hello[1..]);
        assert_eq!(renews(&mut meet_other), 0);
    }

    /// While a renewal is pending the key is on its way out: no Request is
    /// noted and none sent. A Request in play holds off a renewal.
    #[test]
    fn the_renew_window_refuses_requests() {
        let (low, high) = colliding_keys();
        let hello = MeetMessage::Hello { model: PAGER }.encode();
        let request = request_frame();

        let mut meet = Meet::new(PublicKey([1; 32]), PAGER, INTERVAL);
        meet.start(0, low, [1; 32]);
        meet.hear(0, high, true, None, &hello[1..]);
        assert_eq!(renews(&mut meet), 1);
        meet.hear(100, high, false, None, &request[1..]);
        assert_eq!(meet.pending().count(), 0);
        assert!(!meet.ask(200, high));
        assert!(
            core::iter::from_fn(|| meet.poll_action())
                .all(|action| !matches!(action, MeetAction::Send { to: Some(_), .. }))
        );

        let mut meet = Meet::new(PublicKey([1; 32]), PAGER, INTERVAL);
        meet.start(0, low, [1; 32]);
        meet.hear(0, high, false, None, &request[1..]);
        assert_eq!(meet.pending().count(), 1);
        meet.hear(100, high, true, None, &hello[1..]);
        assert_eq!(renews(&mut meet), 0);

        // A declined key's Request is dropped too, not answered Not now.
        assert!(meet.decline(200, high));
        meet.hear(300, high, true, None, &hello[1..]);
        assert_eq!(renews(&mut meet), 1);
        meet.hear(400, high, false, None, &request[1..]);
        assert!(
            core::iter::from_fn(|| meet.poll_action())
                .all(|action| !matches!(action, MeetAction::Send { to: Some(_), .. }))
        );
    }

    #[test]
    fn a_hello_must_ride_a_broadcast() {
        let (mut ana, ben) = listed_pair();
        let hello = MeetMessage::Hello { model: PAGER }.encode();
        ana.meet
            .hear(1_000, PublicKey([7; 32]), false, None, &hello[1..]);
        assert_eq!(ana.meet.stats().malformed, 1);
        let request = request_frame();
        ana.meet.hear(1_000, ben.key(), true, None, &request[1..]);
        assert_eq!(ana.meet.stats().malformed, 2);
        assert_eq!(ana.phase(), MeetPhase::Idle);
    }
}
