//! Ordered keys for what the engine names, so a back end can keep them in
//! sorted maps. Each is the thing's identity laid out as octets: a kind,
//! then the key material, padded to one length.

use umsh_core::{NodeHint, PublicKey};
use umsh_text::engine::ArchiveKey;
use umsh_text::{ConversationKey, SenderScope};

/// A conversation, ordered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct ConversationCode([u8; 49]);

impl From<&ConversationKey> for ConversationCode {
    fn from(conversation: &ConversationKey) -> Self {
        let mut code = [0u8; 49];
        match conversation {
            ConversationKey::Direct { peer } => {
                code[0] = 1;
                code[17..].copy_from_slice(&peer.0);
            }
            ConversationKey::GroupChat { group } => {
                code[0] = 2;
                code[1..17].copy_from_slice(&group.0);
            }
            ConversationKey::GroupDirect { group, peer } => {
                code[0] = 3;
                code[1..17].copy_from_slice(&group.0);
                code[17..].copy_from_slice(&peer.0);
            }
            ConversationKey::Room { room } => {
                code[0] = 4;
                code[17..].copy_from_slice(&room.0);
            }
        }
        Self(code)
    }
}

impl ConversationCode {
    pub(crate) fn as_bytes(&self) -> &[u8; 49] {
        &self.0
    }

    /// The code laid out in `bytes`, if they lay one out.
    pub(crate) fn from_bytes(bytes: [u8; 49]) -> Option<Self> {
        (1..=4).contains(&bytes[0]).then_some(Self(bytes))
    }
}

/// A sender's stream within a conversation, ordered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct SenderCode([u8; 33]);

impl SenderCode {
    pub(crate) const MIN: Self = Self([0; 33]);
    pub(crate) const MAX: Self = Self([u8::MAX; 33]);

    /// The sender this is the code of.
    pub(crate) fn scope(&self) -> SenderScope {
        match self.0[0] {
            0 => SenderScope::Local,
            1 => {
                let mut key = [0u8; 32];
                key.copy_from_slice(&self.0[1..]);
                SenderScope::Peer(PublicKey(key))
            }
            _ => SenderScope::ClaimedMember(NodeHint([self.0[1], self.0[2], self.0[3]])),
        }
    }
}

impl From<&SenderScope> for SenderCode {
    fn from(sender: &SenderScope) -> Self {
        let mut code = [0u8; 33];
        match sender {
            SenderScope::Local => {}
            SenderScope::Peer(key) => {
                code[0] = 1;
                code[1..].copy_from_slice(&key.0);
            }
            SenderScope::ClaimedMember(hint) => {
                code[0] = 2;
                code[1..4].copy_from_slice(&hint.0);
            }
        }
        Self(code)
    }
}

/// Where a wire ID points: a conversation, a sender's stream in it, and
/// the ID.
pub(crate) type AliasCode = (ConversationCode, SenderCode, u8);

/// One archived fragment: its message's conversation and wire ID, then
/// the fragment, with 0 for an unfragmented message and `n + 1` for
/// fragment `n`.
pub(crate) type ArchiveCode = (ConversationCode, u8, u8);

pub(crate) fn archive_code(key: &ArchiveKey) -> ArchiveCode {
    (
        (&key.conversation).into(),
        key.message_id,
        key.fragment
            .map_or(0, |fragment| fragment.saturating_add(1)),
    )
}
