#![cfg_attr(not(test), no_std)]

//! A communicator's durable chat state.
//!
//! - [`ChatStore`]: what a back end keeps—chats, messages, the resend
//!   archive, outbound checkpoints, peers, and groups—and the order it
//!   commits them in.
//! - [`Batch`]: one commit's worth of the text engine's outputs, in the
//!   order the store writes them.
//! - [`MemoryStore`]: the store worked on in memory, alone for tests, or
//!   over a [`Durable`] layer that keeps its records.
//! - [`FlashMapStore`] (feature `flash`): the store kept in a
//!   `sequential-storage` map on flash.
//! - [`conformance`]: the suite every back end passes, power cut between
//!   each step of the commit order included.
//! - [`CommunicatorNode`] (feature `node`): the node behind the interface,
//!   with the device's [`settings`] reached through its own ULCP session
//!   and its chats fed by the device node through [`task`].
//!
//! Device settings and security state are not stored here: the device
//! keeps the first, and the second stays with the MAC.

extern crate alloc;

mod batch;
#[cfg(feature = "node")]
mod chat;
mod durable;
#[cfg(feature = "flash")]
mod flash;
mod ids;
#[cfg(feature = "software-crypto")]
mod meet;
mod memory;
#[cfg(feature = "node")]
mod node;
mod reaction;
mod record;
#[cfg(feature = "node")]
pub mod settings;
mod store;
#[cfg(feature = "node")]
pub mod task;
mod wire;

#[cfg(any(test, feature = "conformance"))]
pub mod conformance;

pub use batch::{Batch, Change, CommitStep, Committed, Subject};
pub use durable::{Durable, MaybeKept, Volatile};
#[cfg(feature = "flash")]
pub use flash::{
    FLASH_BUFFER_LEN, FlashMap, FlashMapStore, RamFlash, RamFlashError, claim_partition,
};
pub use ids::{ChatId, MessageId, PeerId};
pub use memory::{MemoryStore, Quota, RECORD_MAX};
pub use reaction::{CLUSTER_MAX, Cluster, REACTIONS, Reacted, Reaction, Reactions};
pub use record::{
    BODY_MAX, BuiltinGroup, ChatChange, ChatRecord, Delivery, GroupAccess, GroupChange,
    GroupRecord, IDENTITY_MAX, LinkInfo, MessageFlags, MessageMeta, MessageRecord, NAME_MAX, Name,
    PeerChange, PeerFilter, PeerRecord, ROUTE_MAX, ReactorRecord, StoreError, Usage, WireAlias,
};
pub use store::ChatStore;

#[cfg(feature = "node")]
pub use chat::GroupCrypto;
#[cfg(feature = "node")]
pub use node::{AdmitsSender, Clock, CommunicatorNode, PublishAccepted};
#[cfg(feature = "node")]
pub use umsh_text::chat::Seeds;
#[cfg(feature = "node")]
pub use umsh_text::node_adapter::WellKnownGroups;
