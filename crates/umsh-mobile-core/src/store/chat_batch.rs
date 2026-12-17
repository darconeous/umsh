//! One batch of the chat engine's effects, made durable whole.
//!
//! Everything a batch says is written in one transaction: the messages,
//! the conversations they open, senders resolved, resends, delivery
//! evidence, repeats, and the peers it shows were heard. What the app has to
//! hear about it (the transcripts to redraw, the notifications to raise) is
//! read inside the same transaction, so it describes exactly what was
//! written.

use std::collections::{BTreeSet, HashMap};

use rusqlite::{Connection, OptionalExtension, params};

use crate::mobile_chat::{
    GROUP_ADDRESS_PREFIX, MobileChatAliasRecord, MobileChatArchiveLookupRecord,
    MobileChatDeliveryRecord, MobileChatDeliveryState, MobileChatDirection, MobileChatMutationKind,
    MobileChatMutationRecord, MobileChatPartsRequestRecord, MobileChatRepeatRecord,
    MobileChatResendRecord, MobileChatSenderResolutionRecord,
};

use super::chat::{
    MobileStoredChatDeliveryFailureRecord, MobileStoredChatNotificationTargetRecord,
    MobileStoredChatReactionNotificationTargetRecord, apply_aliases, apply_deliveries,
    apply_mutations, apply_parts_requests, apply_repeats, apply_resends, apply_sender_resolution,
    chat_archive, chat_notification_target, chat_reaction_notification_target,
    conversation_address_for_message,
};
use super::peers::touch_last_heard;
use super::requests::{
    accepts, clear_request, is_request, open_request, prune_requests, request_notice, sender_of,
};
use super::{MobileAppStore, MobileStoreError};

/// What stored chat effects changed, for the app to show.
#[derive(Clone, Debug, Default, PartialEq, Eq, uniffi::Record)]
pub struct MobileChatChangesRecord {
    /// The conversations whose transcripts changed.
    pub conversations: Vec<String>,
    /// Something changed that could not be placed in a conversation, so any
    /// transcript may be out of date.
    pub all_conversations: bool,
    /// Arrivals worth telling the user about, in the order they arrived.
    /// Whether one is shown is the app's to decide.
    pub notifications: Vec<MobileChatNotificationRecord>,
    /// Messages of ours that were just given up on.
    pub delivery_failures: Vec<MobileStoredChatDeliveryFailureRecord>,
    /// Peers whose watch for being heard was just set off.
    pub heard_watches: Vec<String>,
}

/// An arrival worth telling the user about.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum MobileChatNotificationRecord {
    Message {
        target: MobileStoredChatNotificationTargetRecord,
    },
    Reaction {
        target: MobileStoredChatReactionNotificationTargetRecord,
    },
    /// A request opened, and none was told of recently. `count` is how
    /// many requests hold unread messages.
    Requests { count: u32 },
}

impl MobileChatChangesRecord {
    /// Add `later`'s changes to these.
    pub(crate) fn merge(&mut self, later: Self) {
        for address in later.conversations {
            if !self.conversations.contains(&address) {
                self.conversations.push(address);
            }
        }
        self.all_conversations |= later.all_conversations;
        self.notifications.extend(later.notifications);
        self.delivery_failures.extend(later.delivery_failures);
        for address in later.heard_watches {
            if !self.heard_watches.contains(&address) {
                self.heard_watches.push(address);
            }
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// One batch of the chat engine's effects, sorted by kind.
#[derive(Clone, Debug, Default)]
pub(crate) struct ChatBatchEffects {
    pub mutations: Vec<MobileChatMutationRecord>,
    pub resends: Vec<MobileChatResendRecord>,
    pub aliases: Vec<MobileChatAliasRecord>,
    pub parts_requests: Vec<MobileChatPartsRequestRecord>,
    pub deliveries: Vec<MobileChatDeliveryRecord>,
    pub repeats: Vec<MobileChatRepeatRecord>,
    pub archive_lookups: Vec<MobileChatArchiveLookupRecord>,
    pub sender_resolutions: Vec<MobileChatSenderResolutionRecord>,
}

/// What the session needs to know about where its effects went.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AppliedChatBatch {
    pub changes: MobileChatChangesRecord,
    /// The payload each archive lookup asked for, when it is still held.
    pub archive_answers: Vec<(u32, Option<Vec<u8>>)>,
}

/// Where the batch is stored, and what it is stored against.
pub(crate) struct ChatBatchContext<'a> {
    pub owner_identity_id: &'a str,
    /// The key digest of each group the session holds a key for, by the
    /// address of its group conversation.
    pub group_digests: &'a HashMap<String, String>,
    /// `EMERGENCY`'s conversation, while its test messages arrive silently.
    pub silent_tests_in: Option<&'a str>,
    pub now_ms: i64,
}

impl MobileAppStore {
    /// Store one batch whole, in one transaction, and report what it
    /// changed. Storing the same batch again changes nothing more, so a
    /// batch whose storing failed can simply be stored again.
    pub(crate) fn apply_chat_batch(
        &self,
        context: &ChatBatchContext<'_>,
        effects: &ChatBatchEffects,
    ) -> Result<AppliedChatBatch, MobileStoreError> {
        self.write(|transaction| apply_batch(transaction, context, effects))
    }
}

fn apply_batch(
    transaction: &Connection,
    context: &ChatBatchContext<'_>,
    effects: &ChatBatchEffects,
) -> Result<AppliedChatBatch, MobileStoreError> {
    let owner = context.owner_identity_id;
    let now_ms = context.now_ms;
    // Ahead of the mutations, which may already answer under the new handle.
    apply_aliases(transaction, owner, &effects.aliases)?;
    // Edits whose originals this phone never had become the messages
    // themselves here; the engine could not flag them to notify, so they are
    // told of below by hand.
    let materialized = apply_mutations(
        transaction,
        owner,
        &effects.mutations,
        context.silent_tests_in,
        now_ms,
    )?;
    // After the mutations: a request is reported ended once what it brought
    // has been said.
    apply_parts_requests(transaction, owner, &effects.parts_requests)?;
    let mut opened = BTreeSet::new();
    let mut new_request = false;
    for address in effects
        .mutations
        .iter()
        .filter_map(|mutation| mutation.conversation_address.as_deref())
    {
        if opened.insert(address) {
            new_request |= open_conversation(transaction, context, address)? == Opened::NewRequest;
        }
    }
    for resolution in &effects.sender_resolutions {
        apply_sender_resolution(transaction, owner, resolution)?;
    }
    // Ahead of the deliveries: a resend's frames are reported under the
    // handle it names, and what was last said of them before no longer
    // holds.
    apply_resends(transaction, owner, &effects.resends, now_ms)?;
    let delivery_failures = apply_deliveries(transaction, owner, &effects.deliveries, now_ms)?;
    apply_repeats(transaction, owner, &effects.repeats, now_ms)?;

    // Ahead of the notifications, so what it evicts never notifies.
    let pruned = prune_requests(transaction, owner)?;
    let (mut conversations, all_conversations) =
        changed_conversations(transaction, owner, effects)?;
    for address in pruned {
        if !conversations.contains(&address) {
            conversations.push(address);
        }
    }
    let mut archive_answers = Vec::with_capacity(effects.archive_lookups.len());
    for lookup in &effects.archive_lookups {
        archive_answers.push((lookup.request_id, chat_archive(transaction, owner, lookup)?));
    }
    let mut heard_watches = Vec::new();
    for address in heard_from(transaction, owner, effects)? {
        if touch_last_heard(transaction, owner, &address, now_ms)? {
            heard_watches.push(address);
        }
    }
    let mut notifications = Vec::new();
    // A request's messages are never told of one by one.
    let mut requests: HashMap<String, bool> = HashMap::new();
    let mut in_request = |address: &str| -> Result<bool, MobileStoreError> {
        if let Some(&request) = requests.get(address) {
            return Ok(request);
        }
        let request = is_request(transaction, owner, address)?;
        requests.insert(address.to_owned(), request);
        Ok(request)
    };
    let flagged = effects.mutations.iter().filter(|mutation| mutation.notify);
    for mutation in flagged.chain(&materialized) {
        if let Some(target) =
            chat_notification_target(transaction, owner, mutation.session_id, mutation.handle)?
        {
            if !in_request(&target.conversation_address)? {
                notifications.push(MobileChatNotificationRecord::Message { target });
            }
        } else if let Some(target) = chat_reaction_notification_target(
            transaction,
            owner,
            mutation.session_id,
            mutation.handle,
        )? && !in_request(&target.conversation_address)?
        {
            notifications.push(MobileChatNotificationRecord::Reaction { target });
        }
    }
    if let Some(count) = request_notice(transaction, owner, now_ms, new_request)? {
        notifications.push(MobileChatNotificationRecord::Requests { count });
    }
    Ok(AppliedChatBatch {
        changes: MobileChatChangesRecord {
            conversations,
            all_conversations,
            notifications,
            delivery_failures,
            heard_watches,
        },
        archive_answers,
    })
}

fn is_group_address(address: &str) -> bool {
    address.starts_with(GROUP_ADDRESS_PREFIX)
}

/// Where an arrival's address led.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Opened {
    /// A conversation, open now or already, or nothing to open.
    Conversation,
    /// A request already kept.
    Request,
    /// A request kept from now on.
    NewRequest,
}

/// Open what a message landed in, if it is not open. From an accepted
/// sender, that is a direct conversation with a peer this phone stores, or
/// the conversation of a group the phone has joined; from anyone else, a
/// request. A group-unicast address from an accepted member opens nothing,
/// as there is no conversation for one to list it.
fn open_conversation(
    transaction: &Connection,
    context: &ChatBatchContext<'_>,
    address: &str,
) -> Result<Opened, MobileStoreError> {
    let owner = context.owner_identity_id;
    if is_group_address(address) {
        let Some(digest) = context.group_digests.get(address) else {
            return Ok(Opened::Conversation);
        };
        transaction.execute(
            "INSERT OR IGNORE INTO group_conversation (
                owner_identity_id, group_record_id, conversation_address, created_at_ms
            )
            SELECT ?1, id, ?2, ?3 FROM mesh_group
            WHERE owner_identity_id = ?1 AND key_digest = ?4 AND joined_phone = 1",
            params![owner, address, context.now_ms, digest],
        )?;
        return Ok(Opened::Conversation);
    }
    let Some(sender) = sender_of(address) else {
        return Ok(Opened::Conversation);
    };
    let direct = sender == address;
    if accepts(transaction, owner, sender)? {
        if direct {
            transaction.execute(
                "INSERT OR IGNORE INTO direct_conversation (
                    owner_identity_id, node_id, created_at_ms
                )
                SELECT ?1, id, ?2 FROM node
                WHERE owner_identity_id = ?1 AND public_address = ?3",
                params![owner, context.now_ms, address],
            )?;
            clear_request(transaction, owner, address)?;
            return Ok(Opened::Conversation);
        }
        // A member saved from its request still has it to show.
        return Ok(if is_request(transaction, owner, address)? {
            Opened::Request
        } else {
            Opened::Conversation
        });
    }
    // Only for what was kept: an edit of nothing it held was dropped.
    let kept = transaction
        .query_row(
            "SELECT 1 FROM chat_message
            WHERE owner_identity_id = ? AND conversation_address = ? LIMIT 1",
            params![owner, address],
            |_| Ok(()),
        )
        .optional()?
        .is_some();
    if !kept {
        return Ok(Opened::Conversation);
    }
    Ok(
        if open_request(transaction, owner, address, sender, context.now_ms)? {
            Opened::NewRequest
        } else {
            Opened::Request
        },
    )
}

/// The conversations whose transcripts the batch changed, and whether any
/// change landed on a message no stored row places.
fn changed_conversations(
    transaction: &Connection,
    owner: &str,
    effects: &ChatBatchEffects,
) -> Result<(Vec<String>, bool), MobileStoreError> {
    let mut addresses = BTreeSet::new();
    let mut unplaced = BTreeSet::new();
    for mutation in &effects.mutations {
        match &mutation.conversation_address {
            Some(address) => {
                addresses.insert(address.clone());
            }
            // One whose row is gone changed nothing.
            None if mutation.kind == MobileChatMutationKind::Placeholder => {
                addresses.extend(conversation_address_for_message(
                    transaction,
                    owner,
                    mutation.session_id,
                    mutation.handle,
                )?);
            }
            None => {
                unplaced.insert((mutation.session_id, mutation.handle));
            }
        }
    }
    for resolution in &effects.sender_resolutions {
        addresses.insert(resolution.conversation_address.clone());
    }
    unplaced.extend(
        effects
            .resends
            .iter()
            .map(|resend| (resend.message.session_id, resend.message.handle)),
    );
    unplaced.extend(
        effects
            .deliveries
            .iter()
            .map(|delivery| (delivery.session_id, delivery.handle)),
    );
    unplaced.extend(
        effects
            .repeats
            .iter()
            .map(|repeat| (repeat.session_id, repeat.handle)),
    );
    unplaced.extend(
        effects
            .parts_requests
            .iter()
            .map(|request| (request.session_id, request.handle)),
    );
    let mut all = false;
    for (session_id, handle) in unplaced {
        match conversation_address_for_message(transaction, owner, session_id, handle)? {
            Some(address) => {
                addresses.insert(address);
            }
            None => all = true,
        }
    }
    Ok((addresses.into_iter().collect(), all))
}

/// The peers the batch shows were heard from: the sender of each message
/// that arrived, and the peer of each direct conversation an
/// acknowledgment came back from. A group is not a peer; a member of one
/// is, once their hint has resolved.
fn heard_from(
    transaction: &Connection,
    owner: &str,
    effects: &ChatBatchEffects,
) -> Result<BTreeSet<String>, MobileStoreError> {
    let mut heard = BTreeSet::new();
    for mutation in &effects.mutations {
        if mutation.direction != Some(MobileChatDirection::Inbound) {
            continue;
        }
        if let Some(address) = &mutation.sender_address {
            heard.insert(address.clone());
        } else if let Some(address) = &mutation.conversation_address
            && !is_group_address(address)
        {
            heard.insert(address.clone());
        }
    }
    for delivery in &effects.deliveries {
        if delivery.state != MobileChatDeliveryState::Acknowledged {
            continue;
        }
        if let Some(address) = conversation_address_for_message(
            transaction,
            owner,
            delivery.session_id,
            delivery.handle,
        )? && !is_group_address(&address)
        {
            heard.insert(address);
        }
    }
    Ok(heard)
}

#[cfg(test)]
mod tests;
