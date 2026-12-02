//! Message requests: what arrived from senders the user has not accepted,
//! kept apart from the conversations until the user accepts or deletes it.
//!
//! Accepting a direct request opens its conversation with the history in
//! it, since messages are kept by address. Sending, reacting, saving and
//! naming the sender accept too. A group-unicast request has no
//! conversation to become: saving its member is all it offers.

use super::mapping::preview;
use super::records::{MobileAppChangesRecord, MobileAppPreviewRecord};
use super::worker::Worker;
use super::{MobileAppCore, MobileAppError};
use crate::store::{MobilePeerUpsertRecord, MobileStoredMessageRequestRecord};

/// Prefix of a group-unicast address.
const GROUP_UNICAST_PREFIX: &str = "chd:";

/// A request, as the Requests list draws it.
///
/// Instants are Unix milliseconds.
#[derive(Clone, Debug, PartialEq, uniffi::Record)]
pub struct MobileAppMessageRequestRecord {
    /// Where its messages are kept, and what the transcript calls take.
    pub conversation_address: String,
    /// Whose request it is: the member, for one sent over a group.
    pub sender_address: String,
    /// It came over a group, to this phone alone.
    pub via_group: bool,
    /// The name the sender last attached; unverified.
    pub sender_handle: Option<String>,
    pub first_seen_at_ms: i64,
    pub last_read_at_ms: i64,
    pub last_message: Option<MobileAppPreviewRecord>,
    pub unread_count: i64,
}

fn request_record(stored: MobileStoredMessageRequestRecord) -> MobileAppMessageRequestRecord {
    MobileAppMessageRequestRecord {
        via_group: stored
            .conversation_address
            .starts_with(GROUP_UNICAST_PREFIX),
        conversation_address: stored.conversation_address,
        sender_address: stored.sender_address,
        sender_handle: stored.sender_handle,
        first_seen_at_ms: stored.first_seen_at_ms,
        last_read_at_ms: stored.last_read_at_ms,
        last_message: stored.last_message.map(preview),
        unread_count: stored.unread_count,
    }
}

fn requests_changed(addresses: Vec<String>) -> MobileAppChangesRecord {
    MobileAppChangesRecord {
        conversations_changed: true,
        transcripts: addresses,
        ..MobileAppChangesRecord::default()
    }
}

impl Worker {
    /// Tell the session which senders the identity accepts, and whether it
    /// refuses the rest. Run on every write that can change who is
    /// accepted, before the write is reported, so a sender accepted is
    /// heard from the next frame on. A failed read leaves the session as
    /// it was.
    pub(super) fn push_senders(&self) {
        let (Some(session), Some(owner)) = (self.session(), self.owner()) else {
            return;
        };
        match self.store.accepted_senders(&owner) {
            Ok(accepted) => session.set_sender_policy(self.refuse_strangers(), &accepted),
            Err(error) => log::warn!(error:? = error; "the accepted senders were not read"),
        }
    }

    /// Open the conversation of a direct request: a row for its sender if
    /// there is none, the conversation, which ends the request, and the
    /// sender registered with the session.
    async fn accept_direct(&self, owner: &str, address: &str) -> Result<(), MobileAppError> {
        if self.store.node(owner, address)?.is_none() {
            self.store.upsert_peer(
                owner.to_owned(),
                address.to_owned(),
                MobilePeerUpsertRecord::default(),
            )?;
        }
        self.store.ensure_direct_conversation(
            owner.to_owned(),
            address.to_owned(),
            self.clock.now_ms(),
        )?;
        self.committed(MobileAppChangesRecord {
            peers_changed: true,
            ..requests_changed(vec![address.to_owned()])
        });
        self.register_peer(owner, address).await;
        Ok(())
    }

    /// Accept the sender of a direct request at `address`, when one is
    /// kept: what sending, reacting, saving and naming do first.
    pub(super) async fn accept_if_requested(
        &self,
        owner: &str,
        address: &str,
    ) -> Result<(), MobileAppError> {
        if address.starts_with(GROUP_UNICAST_PREFIX)
            || !self.store.has_message_request(owner, address)?
        {
            return Ok(());
        }
        self.accept_direct(owner, address).await
    }

    /// As [`Self::accept_if_requested`], without registering the sender
    /// with the session: for a peer it already holds, as a meet's is.
    pub(super) fn accept_held_if_requested(
        &self,
        owner: &str,
        address: &str,
    ) -> Result<bool, MobileAppError> {
        if address.starts_with(GROUP_UNICAST_PREFIX)
            || !self.store.has_message_request(owner, address)?
        {
            return Ok(false);
        }
        self.store.ensure_direct_conversation(
            owner.to_owned(),
            address.to_owned(),
            self.clock.now_ms(),
        )?;
        Ok(true)
    }

    async fn accept_message_request(&self, address: String) -> Result<String, MobileAppError> {
        let owner = self.owner_or_refuse()?;
        if address.starts_with(GROUP_UNICAST_PREFIX) {
            return Err(MobileAppError::InvalidRequest);
        }
        if !self.store.has_message_request(&owner, &address)? {
            // Accepted already, by another path.
            return match self.store.direct_conversation_id(&owner, &address)? {
                Some(_) => Ok(address),
                None => Err(MobileAppError::NotFound),
            };
        }
        self.accept_direct(&owner, &address).await?;
        Ok(address)
    }

    fn decline_message_request(&self, address: String) -> Result<(), MobileAppError> {
        let owner = self.owner_or_refuse()?;
        if self.store.delete_message_request(&owner, &address)? {
            self.forget_conversation(&address);
            self.raise(requests_changed(vec![address]));
        }
        Ok(())
    }

    fn decline_all_message_requests(&self) -> Result<(), MobileAppError> {
        let owner = self.owner_or_refuse()?;
        let deleted = self.store.delete_all_message_requests(&owner)?;
        if deleted.is_empty() {
            return Ok(());
        }
        for address in &deleted {
            self.forget_conversation(address);
        }
        self.raise(requests_changed(deleted));
        Ok(())
    }

    fn mark_message_request_read(&self, address: String) -> Result<(), MobileAppError> {
        let owner = self.owner_or_refuse()?;
        if self
            .store
            .mark_message_request_read(&owner, &address, self.clock.now_ms())?
        {
            self.raise(requests_changed(Vec::new()));
        }
        Ok(())
    }
}

/// A request's address: a peer's, or a group-unicast one.
fn checked_request_address(address: &str) -> Result<(), MobileAppError> {
    if address.starts_with(GROUP_UNICAST_PREFIX) {
        return Ok(());
    }
    super::routes::checked_address(address)
}

#[uniffi::export]
impl MobileAppCore {
    /// The requests, most recently active first.
    pub fn message_requests(&self) -> Result<Vec<MobileAppMessageRequestRecord>, MobileAppError> {
        let owner = self.reader()?;
        Ok(self
            .store
            .message_requests(&owner)?
            .into_iter()
            .map(request_record)
            .collect())
    }

    /// How many requests there are.
    pub fn message_request_count(&self) -> Result<u32, MobileAppError> {
        let owner = self.reader()?;
        Ok(self.store.message_request_count(&owner)?)
    }

    /// Accept a direct request's sender: its conversation opens with the
    /// request's messages in it. Answers with the conversation's address.
    /// A group-unicast request is `InvalidRequest`: save its member
    /// instead. `NotFound` when there is no such request.
    pub async fn accept_message_request(&self, address: String) -> Result<String, MobileAppError> {
        checked_request_address(&address)?;
        self.command(move |worker| async move { worker.accept_message_request(address).await })
            .await
    }

    /// Delete a request and every message in it. Nothing there is not an
    /// error.
    pub async fn decline_message_request(&self, address: String) -> Result<(), MobileAppError> {
        checked_request_address(&address)?;
        self.command(move |worker| async move { worker.decline_message_request(address) })
            .await
    }

    /// Delete every request and every message in them.
    pub async fn decline_all_message_requests(&self) -> Result<(), MobileAppError> {
        self.command(|worker| async move { worker.decline_all_message_requests() })
            .await
    }

    /// Mark a request read as of now. Nothing there is not an error.
    pub async fn mark_message_request_read(&self, address: String) -> Result<(), MobileAppError> {
        checked_request_address(&address)?;
        self.command(move |worker| async move { worker.mark_message_request_read(address) })
            .await
    }
}
