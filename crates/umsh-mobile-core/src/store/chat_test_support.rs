//! What the chat domain's tests share: a store, and mutations shaped the
//! way the engine reports them.

use std::sync::Arc;

use rusqlite::types::FromSql;

use umsh_text::gaps::Gaps;

use crate::mobile_chat::{
    MobileChatAliasRecord, MobileChatArchiveLookupRecord, MobileChatDeliveryRecord,
    MobileChatDeliveryState, MobileChatDirection, MobileChatMutationKind, MobileChatMutationRecord,
    MobileChatPartsRequestRecord, MobileChatPresence, MobileChatRepeatRecord,
    MobileChatResendRecord, MobileChatSenderResolutionRecord,
};

use super::chat::{
    MobileStoredChatDeliveryFailureRecord, MobileStoredChatNotificationTargetRecord,
    MobileStoredChatReactionNotificationTargetRecord, apply_aliases, apply_deliveries,
    apply_mutations, apply_parts_requests, apply_repeats, apply_resends, apply_sender_resolution,
    chat_archive, chat_notification_target, chat_reaction_notification_target,
    conversation_address_for_message,
};
use super::{
    MobileAppStore, MobileStoreError, MobileStoredChatMessageRecord,
    MobileStoredChatMessageRefRecord,
};

pub(super) const OWNER: &str = "alice";
/// The instant the tests apply things at.
pub(super) const NOW: i64 = 1_800_000_000_000;

pub(super) fn open() -> (tempfile::TempDir, Arc<MobileAppStore>) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory
        .path()
        .join("application.sqlite")
        .display()
        .to_string();
    let store = MobileAppStore::open(path).unwrap();
    store
        .insert_identity(OWNER.into(), "alice-public".into(), 1)
        .unwrap();
    (directory, store)
}

/// Save a peer, so the identity accepts what it sends.
pub(super) fn accept(store: &MobileAppStore, address: &str) {
    store
        .upsert_peer(
            OWNER.into(),
            address.into(),
            super::MobilePeerUpsertRecord {
                is_saved: true,
                ..super::MobilePeerUpsertRecord::default()
            },
        )
        .unwrap();
}

/// A present, complete, one-frame `Insert` in `address`, with no body.
pub(super) fn insert(
    session_id: u64,
    handle: u32,
    address: &str,
    direction: MobileChatDirection,
) -> MobileChatMutationRecord {
    MobileChatMutationRecord {
        session_id,
        handle,
        revision: 0,
        kind: MobileChatMutationKind::Insert,
        conversation_address: Some(address.into()),
        sender_address: None,
        sender_hint: None,
        direction: Some(direction),
        message_type: Some(0),
        wire_id: None,
        epoch: Some(0),
        client_token: None,
        sender_handle: None,
        regarding_handle: None,
        regarding_wire_id: None,
        regarding_direction: None,
        regarding_sender_hint: None,
        regarding_unknown: false,
        unknown_original: false,
        background_color: None,
        text_color: None,
        original_handle: None,
        original_wire_id: None,
        original_direction: None,
        original_sender_hint: None,
        body: Some(String::new()),
        complete: Some(true),
        present_fragments: Some(1),
        fragment_count: Some(1),
        finalized: Some(true),
        gaps: Gaps::default(),
        presence: MobileChatPresence::Present,
        received_late: false,
        notify: false,
        rx: None,
        forward_secret: None,
    }
}

/// An inbound message in `address` with a wire ID and a body.
pub(super) fn inbound(
    session_id: u64,
    handle: u32,
    address: &str,
    wire_id: u8,
    body: &str,
) -> MobileChatMutationRecord {
    MobileChatMutationRecord {
        wire_id: Some(wire_id),
        body: Some(body.into()),
        ..insert(session_id, handle, address, MobileChatDirection::Inbound)
    }
}

/// One of ours in `address` with a wire ID and a body.
pub(super) fn outbound(
    session_id: u64,
    handle: u32,
    address: &str,
    wire_id: u8,
    body: &str,
) -> MobileChatMutationRecord {
    MobileChatMutationRecord {
        wire_id: Some(wire_id),
        body: Some(body.into()),
        ..insert(session_id, handle, address, MobileChatDirection::Outbound)
    }
}

/// A revision of another mutation's message: an `Edit` or a `Delete`
/// written under its own handle, naming the original by live handle.
pub(super) fn revision(
    kind: MobileChatMutationKind,
    session_id: u64,
    handle: u32,
    address: &str,
    original_handle: u32,
    body: Option<&str>,
) -> MobileChatMutationRecord {
    MobileChatMutationRecord {
        kind,
        direction: None,
        original_handle: Some(original_handle),
        body: body.map(str::to_owned),
        ..insert(session_id, handle, address, MobileChatDirection::Outbound)
    }
}

pub(super) fn apply(
    store: &MobileAppStore,
    mutations: Vec<MobileChatMutationRecord>,
) -> Vec<MobileChatMutationRecord> {
    store
        .apply_chat_mutations(OWNER.into(), mutations, NOW, None)
        .unwrap()
}

pub(super) fn delivery(
    session_id: u64,
    handle: u32,
    fragment_index: Option<u8>,
    state: MobileChatDeliveryState,
) -> MobileChatDeliveryRecord {
    MobileChatDeliveryRecord {
        session_id,
        handle,
        fragment_index,
        state,
        via_flood: false,
    }
}

/// Every message in a conversation, oldest first.
pub(super) fn transcript(
    store: &MobileAppStore,
    address: &str,
) -> Vec<MobileStoredChatMessageRecord> {
    store
        .chat_message_page_newest(OWNER.into(), address.into(), 500)
        .unwrap()
        .messages
}

/// The one message in `address` with `body`.
pub(super) fn message(
    store: &MobileAppStore,
    address: &str,
    body: &str,
) -> MobileStoredChatMessageRecord {
    let mut found = transcript(store, address)
        .into_iter()
        .filter(|message| message.body == body);
    let message = found
        .next()
        .unwrap_or_else(|| panic!("no message {body:?}"));
    assert!(found.next().is_none(), "two messages {body:?}");
    message
}

/// A stored message's identity.
pub(super) fn reference(session_id: &str, handle: u32) -> MobileStoredChatMessageRefRecord {
    MobileStoredChatMessageRefRecord {
        session_id: session_id.into(),
        handle,
    }
}

/// One value read straight from the database.
pub(super) fn scalar<T: FromSql>(store: &MobileAppStore, sql: &str) -> T {
    store
        .connection()
        .query_row(sql, [], |row| row.get(0))
        .unwrap()
}

/// The per-kind writes the chat store makes in one transaction, one at a
/// time, for the tests of each.
impl MobileAppStore {
    pub(crate) fn conversation_address_for_message(
        &self,
        owner_identity_id: String,
        session_id: u64,
        handle: u32,
    ) -> Result<Option<String>, MobileStoreError> {
        conversation_address_for_message(&self.connection(), &owner_identity_id, session_id, handle)
    }

    pub(crate) fn chat_notification_target(
        &self,
        owner_identity_id: String,
        session_id: u64,
        handle: u32,
    ) -> Result<Option<MobileStoredChatNotificationTargetRecord>, MobileStoreError> {
        chat_notification_target(&self.connection(), &owner_identity_id, session_id, handle)
    }

    pub(crate) fn chat_reaction_notification_target(
        &self,
        owner_identity_id: String,
        session_id: u64,
        handle: u32,
    ) -> Result<Option<MobileStoredChatReactionNotificationTargetRecord>, MobileStoreError> {
        chat_reaction_notification_target(
            &self.connection(),
            &owner_identity_id,
            session_id,
            handle,
        )
    }

    pub(crate) fn apply_sender_resolution(
        &self,
        owner_identity_id: String,
        resolution: MobileChatSenderResolutionRecord,
    ) -> Result<(), MobileStoreError> {
        apply_sender_resolution(&self.connection(), &owner_identity_id, &resolution)
    }

    pub(crate) fn apply_chat_mutations(
        &self,
        owner_identity_id: String,
        mutations: Vec<MobileChatMutationRecord>,
        now_ms: i64,
        silent_tests_in: Option<String>,
    ) -> Result<Vec<MobileChatMutationRecord>, MobileStoreError> {
        self.write(|transaction| {
            apply_mutations(
                transaction,
                &owner_identity_id,
                &mutations,
                silent_tests_in.as_deref(),
                now_ms,
            )
        })
    }

    pub(crate) fn apply_chat_deliveries(
        &self,
        owner_identity_id: String,
        deliveries: Vec<MobileChatDeliveryRecord>,
        now_ms: i64,
    ) -> Result<Vec<MobileStoredChatDeliveryFailureRecord>, MobileStoreError> {
        self.write(|transaction| {
            apply_deliveries(transaction, &owner_identity_id, &deliveries, now_ms)
        })
    }

    pub(crate) fn apply_chat_repeats(
        &self,
        owner_identity_id: String,
        repeats: Vec<MobileChatRepeatRecord>,
        now_ms: i64,
    ) -> Result<(), MobileStoreError> {
        if repeats.is_empty() {
            return Ok(());
        }
        self.write(|transaction| apply_repeats(transaction, &owner_identity_id, &repeats, now_ms))
    }

    pub(crate) fn chat_archive(
        &self,
        owner_identity_id: String,
        lookup: MobileChatArchiveLookupRecord,
    ) -> Result<Option<Vec<u8>>, MobileStoreError> {
        chat_archive(&self.connection(), &owner_identity_id, &lookup)
    }

    pub(crate) fn apply_chat_resends(
        &self,
        owner_identity_id: String,
        resends: Vec<MobileChatResendRecord>,
        now_ms: i64,
    ) -> Result<(), MobileStoreError> {
        if resends.is_empty() {
            return Ok(());
        }
        self.write(|transaction| apply_resends(transaction, &owner_identity_id, &resends, now_ms))
    }

    pub(crate) fn apply_chat_parts_requests(
        &self,
        owner_identity_id: String,
        requests: Vec<MobileChatPartsRequestRecord>,
    ) -> Result<(), MobileStoreError> {
        self.write(|transaction| apply_parts_requests(transaction, &owner_identity_id, &requests))
    }

    /// Have what is said under `handle` of engine session `session_id`
    /// revise the row `target`, as a request for a message's parts does.
    pub(crate) fn alias_chat_message(
        &self,
        owner_identity_id: String,
        session_id: u64,
        handle: u32,
        target: MobileStoredChatMessageRefRecord,
    ) -> Result<(), MobileStoreError> {
        let alias = MobileChatAliasRecord {
            session_id,
            handle,
            target_session_id: target.session_id,
            target_handle: target.handle,
        };
        self.write(|transaction| apply_aliases(transaction, &owner_identity_id, &[alias]))
    }
}
