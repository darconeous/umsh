//! Which senders each local identity accepts, and whether it refuses the
//! rest: what the MAC asks before acknowledging a frame, what the chat
//! engine ranks streams by, and what the drain checks text against.
//!
//! One table for the process, since the MAC keeps a `'static` reference,
//! keyed by the local identity's key. An identity the app core has not yet
//! described accepts everyone.

use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{PoisonError, RwLock};

use umsh_core::PublicKey;
use umsh_mac::SenderAdmission;
use umsh_text::requests::AcceptedSenders;

/// The table the sessions install and the app core fills.
pub(crate) static SENDERS: Senders = Senders::new();

pub(crate) struct Senders {
    identities: RwLock<BTreeMap<[u8; 32], Policy>>,
    /// Bumped on every change, so each policy can carry when it changed.
    revisions: AtomicU64,
    /// Text dropped from senders a refusing identity does not accept.
    declined_text: AtomicU64,
}

struct Policy {
    refuse: bool,
    accepted: HashSet<[u8; 32]>,
    revision: u64,
}

impl Senders {
    const fn new() -> Self {
        Self {
            identities: RwLock::new(BTreeMap::new()),
            revisions: AtomicU64::new(0),
            declined_text: AtomicU64::new(0),
        }
    }

    /// Describe `local`: the senders it accepts, and whether it refuses
    /// the rest.
    pub(crate) fn set(&self, local: &PublicKey, refuse: bool, accepted: HashSet<[u8; 32]>) {
        let mut identities = self
            .identities
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if identities
            .get(&local.0)
            .is_some_and(|policy| policy.refuse == refuse && policy.accepted == accepted)
        {
            return;
        }
        let revision = self.revisions.fetch_add(1, Ordering::Relaxed) + 1;
        identities.insert(
            local.0,
            Policy {
                refuse,
                accepted,
                revision,
            },
        );
    }

    /// The senders `local` accepts, when they changed since `seen`, with
    /// the revision to remember. `None` when nothing changed, or nothing
    /// was ever said of `local`.
    pub(crate) fn accepted_since(
        &self,
        local: &PublicKey,
        seen: u64,
    ) -> Option<(u64, AcceptedSenders)> {
        let identities = self
            .identities
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        let policy = identities.get(&local.0)?;
        (policy.revision != seen).then(|| {
            (
                policy.revision,
                policy.accepted.iter().map(|key| PublicKey(*key)).collect(),
            )
        })
    }

    /// Whether text from `sender` to `local` is to be dropped: it requested
    /// no acknowledgment, `local` refuses senders it does not accept, and
    /// this is one. Counted. What requested an acknowledgment was judged
    /// before it was acknowledged, and is never dropped after.
    pub(crate) fn declines_text(
        &self,
        local: &PublicKey,
        sender: &PublicKey,
        ack_requested: bool,
    ) -> bool {
        if ack_requested || self.admits(local, sender) {
            return false;
        }
        self.declined_text.fetch_add(1, Ordering::Relaxed);
        true
    }

    /// How much text has been dropped from senders not accepted.
    #[cfg(test)]
    pub(crate) fn declined_text(&self) -> u64 {
        self.declined_text.load(Ordering::Relaxed)
    }
}

impl SenderAdmission for Senders {
    fn admits(&self, local: &PublicKey, sender: &PublicKey) -> bool {
        if local == sender {
            return true;
        }
        let identities = self
            .identities
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        match identities.get(&local.0) {
            Some(policy) if policy.refuse => policy.accepted.contains(&sender.0),
            _ => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Keys no other test describes: the table is the process's.
    const LOCAL: PublicKey = PublicKey([0xd1; 32]);
    const FRIEND: PublicKey = PublicKey([0xd2; 32]);
    const STRANGER: PublicKey = PublicKey([0xd3; 32]);

    #[test]
    fn only_a_refusing_identity_declines_and_never_itself() {
        let senders = Senders::new();
        // Never described: everyone.
        assert!(senders.admits(&LOCAL, &STRANGER));
        senders.set(&LOCAL, false, HashSet::from([FRIEND.0]));
        assert!(senders.admits(&LOCAL, &STRANGER));
        assert!(!senders.declines_text(&LOCAL, &STRANGER, false));
        senders.set(&LOCAL, true, HashSet::from([FRIEND.0]));
        assert!(senders.admits(&LOCAL, &FRIEND));
        assert!(senders.admits(&LOCAL, &LOCAL));
        assert!(!senders.admits(&LOCAL, &STRANGER));
        assert!(senders.declines_text(&LOCAL, &STRANGER, false));
        assert_eq!(senders.declined_text(), 1);
        // What requested an acknowledgment is kept, and not counted.
        assert!(!senders.declines_text(&LOCAL, &STRANGER, true));
        assert_eq!(senders.declined_text(), 1);
        // Another identity is its own.
        assert!(senders.admits(&FRIEND, &STRANGER));
    }

    #[test]
    fn the_accepted_set_is_handed_on_only_when_it_changes() {
        let senders = Senders::new();
        assert!(senders.accepted_since(&LOCAL, 0).is_none());
        senders.set(&LOCAL, false, HashSet::from([FRIEND.0]));
        let (seen, accepted) = senders.accepted_since(&LOCAL, 0).unwrap();
        assert!(accepted.contains(&FRIEND));
        assert!(!accepted.contains(&STRANGER));
        senders.set(&LOCAL, false, HashSet::from([FRIEND.0]));
        assert!(senders.accepted_since(&LOCAL, seen).is_none());
        // Refusal alone is a change too: the set is handed on again.
        senders.set(&LOCAL, true, HashSet::from([FRIEND.0]));
        assert!(senders.accepted_since(&LOCAL, seen).is_some());
    }
}
