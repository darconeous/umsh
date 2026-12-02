//! Sender standing: whether the engine spends shared resources on a sender.
//!
//! Keys cost nothing to mint, so a direct or group-direct sender the user
//! has not accepted must not be able to consume what accepted peers need.
//! The engine holds such a sender's streams to a small share of its stream
//! table and reassembly pool, evicts them only among themselves, and never
//! repairs their gaps on its own (a gap waits for the user, as an idle
//! group gap does).
//!
//! Which senders are accepted is the client's policy; it feeds the engine
//! through [`crate::chat::ChatFacade::set_accepted`] or
//! [`crate::engine::Engine::set_standing`]. Group Chat and Room streams are
//! always accepted: joining the group or room was the user's choice.

use umsh_core::PublicKey;

use crate::model::ConversationKey;

/// Inbound streams of unaccepted senders the engine holds at once.
pub const UNACCEPTED_STREAMS: usize = 4;

/// Reassembly slots unaccepted senders may hold at once.
pub const UNACCEPTED_SLOTS: usize = 1;

/// How the engine treats the streams of one conversation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Standing {
    /// Full share of streams and reassembly, and automatic repair.
    #[default]
    Accepted,
    /// A capped share, evicted only among themselves, no automatic repair.
    Unaccepted,
}

impl Standing {
    pub fn is_accepted(self) -> bool {
        self == Self::Accepted
    }
}

/// The standing of `conversation`, given which long-term keys are accepted.
pub fn standing(
    conversation: &ConversationKey,
    is_accepted: impl Fn(&PublicKey) -> bool,
) -> Standing {
    match conversation {
        ConversationKey::Direct { peer } | ConversationKey::GroupDirect { peer, .. } => {
            if is_accepted(peer) {
                Standing::Accepted
            } else {
                Standing::Unaccepted
            }
        }
        ConversationKey::GroupChat { .. } | ConversationKey::Room { .. } => Standing::Accepted,
    }
}

/// A set of accepted long-term keys.
#[cfg(feature = "alloc")]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AcceptedSenders(alloc::collections::BTreeSet<[u8; 32]>);

#[cfg(feature = "alloc")]
impl AcceptedSenders {
    pub fn contains(&self, key: &PublicKey) -> bool {
        self.0.contains(&key.0)
    }

    pub fn insert(&mut self, key: PublicKey) -> bool {
        self.0.insert(key.0)
    }

    pub fn remove(&mut self, key: &PublicKey) -> bool {
        self.0.remove(&key.0)
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The standing of `conversation` against this set.
    pub fn standing(&self, conversation: &ConversationKey) -> Standing {
        standing(conversation, |key| self.contains(key))
    }
}

#[cfg(feature = "alloc")]
impl FromIterator<PublicKey> for AcceptedSenders {
    fn from_iter<I: IntoIterator<Item = PublicKey>>(iter: I) -> Self {
        Self(iter.into_iter().map(|key| key.0).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use umsh_core::ShortGroupId;

    const PEER: PublicKey = PublicKey([0x11; 32]);
    const OTHER: PublicKey = PublicKey([0x22; 32]);
    const GROUP: ShortGroupId = ShortGroupId([7; 16]);

    #[test]
    fn only_one_to_one_conversations_can_be_unaccepted() {
        let accepted = |key: &PublicKey| *key == PEER;
        let cases = [
            (ConversationKey::Direct { peer: PEER }, Standing::Accepted),
            (
                ConversationKey::Direct { peer: OTHER },
                Standing::Unaccepted,
            ),
            (
                ConversationKey::GroupDirect {
                    group: GROUP,
                    peer: OTHER,
                },
                Standing::Unaccepted,
            ),
            (
                ConversationKey::GroupChat { group: GROUP },
                Standing::Accepted,
            ),
            (ConversationKey::Room { room: OTHER }, Standing::Accepted),
        ];
        for (conversation, expected) in cases {
            assert_eq!(standing(&conversation, accepted), expected);
        }
    }
}
