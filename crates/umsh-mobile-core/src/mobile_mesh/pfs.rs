//! What the phone shows of its sessions with forward secrecy, peer by peer:
//! where each stands as the node knows it, any retired one kept, and how
//! the last session with each peer ended or the last attempt failed.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use umsh_core::PublicKey;
use umsh_node::{PfsEndReason, PfsFailure, PfsPhase, PfsView};

use super::encode_peer_address;

/// Where a session with a peer stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum MobilePfsPhase {
    None,
    /// Asked for, by either end, and not yet confirmed.
    Starting,
    Active,
}

/// How the last session with a peer ended, or how this phone's last
/// request for one failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum MobilePfsOutcome {
    Expired,
    EndedHere,
    EndedByPeer,
    /// A request, or a session's traffic, went unanswered.
    NoResponse,
    /// No room for another session.
    TooMany,
    /// The request could not be sent.
    NotSent,
    Failed,
}

impl MobilePfsOutcome {
    /// Whether this says how an attempt failed, not how a session ended.
    #[must_use]
    pub fn attempt(self) -> bool {
        matches!(
            self,
            Self::NoResponse | Self::TooMany | Self::NotSent | Self::Failed
        )
    }
}

/// A peer's session with forward secrecy, as this phone knows it.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct MobilePfsSessionRecord {
    /// The peer's address.
    pub address: String,
    pub phase: MobilePfsPhase,
    /// When an active session ends, in milliseconds since the Unix epoch.
    pub ends_at_ms: Option<u64>,
    /// Whether this phone asked for the session.
    pub started_here: bool,
    pub last: Option<MobilePfsOutcome>,
    /// When the retired session kept for the peer ends, in milliseconds
    /// since the Unix epoch.
    pub retired_ends_at_ms: Option<u64>,
    /// Whether the retired session is being ended, and waits for the peer
    /// to acknowledge it.
    pub retired_closing: bool,
}

/// What the node said of a session since it was last read.
enum Heard {
    Ended(PfsEndReason),
    Failed(PfsFailure),
}

/// The outcomes kept per peer, and what the node reported since they were
/// last taken in.
#[derive(Default)]
pub(super) struct PfsBook {
    heard: Rc<RefCell<Vec<(PublicKey, Heard)>>>,
    last: BTreeMap<[u8; 32], MobilePfsOutcome>,
    /// What was last reported. A session starts with nothing to report.
    reported: (Vec<String>, Vec<MobilePfsSessionRecord>),
}

impl PfsBook {
    /// What to hand `on_pfs_ended`.
    pub(super) fn ended(&self) -> impl FnMut(PublicKey, PfsEndReason) + 'static {
        let heard = self.heard.clone();
        move |peer, why| heard.borrow_mut().push((peer, Heard::Ended(why)))
    }

    /// What to hand `on_pfs_failed`.
    pub(super) fn failed(&self) -> impl FnMut(PublicKey, PfsFailure) + 'static {
        let heard = self.heard.clone();
        move |peer, why| heard.borrow_mut().push((peer, Heard::Failed(why)))
    }

    /// Keep `outcome` as how the last session with `peer` went.
    pub(super) fn note(&mut self, peer: &PublicKey, outcome: MobilePfsOutcome) {
        self.last.insert(peer.0, outcome);
    }

    /// Keep how this phone's request for a session with `peer` failed.
    pub(super) fn note_failure(&mut self, peer: &PublicKey, why: PfsFailure) {
        self.note(peer, failed(why));
    }

    /// `conversations` and `sessions`, when either differs from what was
    /// last reported.
    pub(super) fn changed(
        &mut self,
        conversations: Vec<String>,
        sessions: Vec<MobilePfsSessionRecord>,
    ) -> Option<(Vec<String>, Vec<MobilePfsSessionRecord>)> {
        let now = (conversations, sessions);
        if self.reported == now {
            return None;
        }
        self.reported.clone_from(&now);
        Some(now)
    }

    /// Every peer with a session, a retired one, or an outcome kept, from
    /// the node's `views` at `now_ms` on the wall clock. A failure while a
    /// session is held is a renewal's, and leaves it as it was; a retired
    /// session's end leaves the last outcome as it was.
    pub(super) fn sessions(
        &mut self,
        views: &[(PublicKey, PfsView)],
        now_ms: u64,
    ) -> Vec<MobilePfsSessionRecord> {
        let views: BTreeMap<[u8; 32], &PfsView> =
            views.iter().map(|(peer, view)| (peer.0, view)).collect();
        for (peer, heard) in self.heard.borrow_mut().drain(..) {
            let outcome = match heard {
                Heard::Ended(PfsEndReason::Retired) => continue,
                Heard::Ended(why) => ended(why),
                Heard::Failed(_)
                    if views
                        .get(&peer.0)
                        .is_some_and(|view| matches!(view.phase, PfsPhase::Active { .. })) =>
                {
                    continue;
                }
                Heard::Failed(why) => failed(why),
            };
            self.last.insert(peer.0, outcome);
        }
        let peers: BTreeSet<[u8; 32]> = views.keys().chain(self.last.keys()).copied().collect();
        peers
            .into_iter()
            .map(|peer| {
                let view = views.get(&peer).copied().copied().unwrap_or_default();
                record(
                    &PublicKey(peer),
                    &view,
                    self.last.get(&peer).copied(),
                    now_ms,
                )
            })
            .collect()
    }
}

fn record(
    peer: &PublicKey,
    view: &PfsView,
    last: Option<MobilePfsOutcome>,
    now_ms: u64,
) -> MobilePfsSessionRecord {
    // In whole seconds, so reading the same session again reads the same.
    let at = |remaining_ms: u64| now_ms.saturating_add(remaining_ms) / 1000 * 1000;
    let (phase, ends_at_ms, started_here) = match view.phase {
        PfsPhase::None => (MobilePfsPhase::None, None, false),
        PfsPhase::Requested => (MobilePfsPhase::Starting, None, true),
        PfsPhase::Answered => (MobilePfsPhase::Starting, None, false),
        PfsPhase::Active {
            remaining_ms,
            requested_here,
        } => (
            MobilePfsPhase::Active,
            Some(at(remaining_ms)),
            requested_here,
        ),
    };
    MobilePfsSessionRecord {
        address: encode_peer_address(peer),
        phase,
        ends_at_ms,
        started_here,
        last,
        retired_ends_at_ms: view.retired.map(|retired| at(retired.remaining_ms)),
        retired_closing: view.retired.is_some_and(|retired| retired.closing),
    }
}

/// How a session that ended for `why` reads.
fn ended(why: PfsEndReason) -> MobilePfsOutcome {
    match why {
        PfsEndReason::Expired => MobilePfsOutcome::Expired,
        PfsEndReason::EndedByPeer => MobilePfsOutcome::EndedByPeer,
        PfsEndReason::Undelivered | PfsEndReason::Retired => MobilePfsOutcome::NoResponse,
    }
}

/// How a request that failed for `why` reads.
fn failed(why: PfsFailure) -> MobilePfsOutcome {
    match why {
        PfsFailure::Timeout => MobilePfsOutcome::NoResponse,
        PfsFailure::Capacity => MobilePfsOutcome::TooMany,
        PfsFailure::Send => MobilePfsOutcome::NotSent,
        PfsFailure::SessionMissing | PfsFailure::Crypto | PfsFailure::Other => {
            MobilePfsOutcome::Failed
        }
    }
}
