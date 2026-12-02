//! Message requests: what arrives from a sender the identity has not
//! accepted. Its messages are kept under their conversation address as any
//! others are, but no conversation lists them; a `message_request` row
//! does, until the user accepts the sender or deletes the request.
//!
//! A sender is accepted when it is the identity itself, its node is saved,
//! on the device's identity, or has a system role, or a direct
//! conversation with it exists. A group-unicast address is judged by its
//! member: a group key is not consent.
//!
//! Requests are held to a quota, since keys cost nothing to mint: so many
//! messages per request, so many requests, so many bytes across them. A
//! request notifies only when it is new, and then at most once per
//! [`REQUEST_NOTIFY_GAP_MS`] across every request.

use rusqlite::{Connection, OptionalExtension, params};

use super::conversations::{
    MobileStoredConversationPreviewRecord, conversation_tail, purge_conversation_history,
    tail_columns, tail_join,
};
use super::{MobileAppStore, MobileStoreError};

/// The least time between two notifications of new requests.
pub(crate) const REQUEST_NOTIFY_GAP_MS: i64 = 10 * 60 * 1_000;
/// The most messages a request keeps; older ones go first.
pub(crate) const REQUEST_MESSAGES_KEPT: i64 = 20;
/// The most requests kept; the least recently active go first.
pub(crate) const REQUEST_THREADS_KEPT: usize = 32;
/// The most message text, in bytes, kept across every request.
pub(crate) const REQUEST_BYTES_KEPT: i64 = 64 * 1_024;

/// Prefix of a Group Chat's address, which is never a request.
const GROUP_PREFIX: &str = "ch:";
/// Prefix of a group-unicast address, `chd:<group>:<member>`.
const GROUP_UNICAST_PREFIX: &str = "chd:";

/// A request, as the Requests list draws it.
///
/// Instants are Unix milliseconds.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct MobileStoredMessageRequestRecord {
    /// Where its messages are kept: the sender's address, or a
    /// group-unicast address.
    pub conversation_address: String,
    /// Whose request it is: the member, for a group-unicast address.
    pub sender_address: String,
    pub first_seen_at_ms: i64,
    pub last_read_at_ms: i64,
    pub last_message: Option<MobileStoredConversationPreviewRecord>,
    /// Counted as a conversation's is.
    pub unread_count: i64,
    /// The name the sender last attached to a message; unverified.
    pub sender_handle: Option<String>,
}

/// The sender a conversation address is judged by: the peer of a direct
/// one, the member of a group-unicast one. `None` for a Group Chat, which
/// is never a request, and for a group-unicast address with no member.
pub(super) fn sender_of(address: &str) -> Option<&str> {
    if let Some(rest) = address.strip_prefix(GROUP_UNICAST_PREFIX) {
        return rest
            .split_once(':')
            .map(|(_, member)| member)
            .filter(|member| !member.is_empty());
    }
    (!address.starts_with(GROUP_PREFIX)).then_some(address)
}

/// What makes the identity's node row `n` an accepted sender's.
const ACCEPTED_NODE: &str = "(n.is_saved = 1 OR n.on_dev_identity = 1
    OR n.system_role IS NOT NULL
    OR EXISTS (SELECT 1 FROM direct_conversation c WHERE c.node_id = n.id))";

/// Whether `sender` is accepted by the identity.
pub(super) fn accepts(
    connection: &Connection,
    owner_identity_id: &str,
    sender: &str,
) -> Result<bool, MobileStoreError> {
    Ok(connection.query_row(
        &format!(
            "SELECT EXISTS (
                SELECT 1 FROM local_identity WHERE id = ?1 AND public_address = ?2
            ) OR EXISTS (
                SELECT 1 FROM node n
                WHERE n.owner_identity_id = ?1 AND n.public_address = ?2
                    AND {ACCEPTED_NODE}
            )"
        ),
        params![owner_identity_id, sender],
        |row| row.get(0),
    )?)
}

/// The address of every sender the identity accepts, its own among them.
fn accepted_senders(
    connection: &Connection,
    owner_identity_id: &str,
) -> Result<Vec<String>, MobileStoreError> {
    Ok(connection
        .prepare(&format!(
            "SELECT public_address FROM local_identity WHERE id = ?1
            UNION
            SELECT n.public_address FROM node n
            WHERE n.owner_identity_id = ?1 AND {ACCEPTED_NODE}"
        ))?
        .query_map(params![owner_identity_id], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?)
}

/// Whether what arrives at `address` comes from an accepted sender. A Group
/// Chat's always does.
pub(super) fn accepts_address(
    connection: &Connection,
    owner_identity_id: &str,
    address: &str,
) -> Result<bool, MobileStoreError> {
    match sender_of(address) {
        Some(sender) => accepts(connection, owner_identity_id, sender),
        None => Ok(!address.starts_with(GROUP_UNICAST_PREFIX)),
    }
}

/// Whether a request is kept under `address`.
pub(super) fn is_request(
    connection: &Connection,
    owner_identity_id: &str,
    address: &str,
) -> Result<bool, MobileStoreError> {
    Ok(connection
        .query_row(
            "SELECT 1 FROM message_request
            WHERE owner_identity_id = ? AND conversation_address = ?",
            params![owner_identity_id, address],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

/// Keep a request under `address`, from `sender`. Whether it is new.
pub(super) fn open_request(
    connection: &Connection,
    owner_identity_id: &str,
    address: &str,
    sender: &str,
    now_ms: i64,
) -> Result<bool, MobileStoreError> {
    Ok(connection.execute(
        "INSERT OR IGNORE INTO message_request (
            owner_identity_id, conversation_address, sender_address, first_seen_at_ms
        ) VALUES (?, ?, ?, ?)",
        params![owner_identity_id, address, sender, now_ms],
    )? > 0)
}

/// Forget the request under `address`, keeping its messages: the sender
/// was accepted.
pub(super) fn clear_request(
    connection: &Connection,
    owner_identity_id: &str,
    address: &str,
) -> Result<(), MobileStoreError> {
    connection.execute(
        "DELETE FROM message_request WHERE owner_identity_id = ? AND conversation_address = ?",
        params![owner_identity_id, address],
    )?;
    Ok(())
}

/// Remove everything kept under `address`: its messages, archive and
/// delivery fragments, what the ledger holds of them, the stream
/// checkpoint, and the request. What deleting or evicting a request does,
/// so nothing of it lingers to bring it back.
pub(super) fn delete_thread(
    connection: &Connection,
    owner_identity_id: &str,
    address: &str,
) -> Result<(), MobileStoreError> {
    forget_messages(
        connection,
        owner_identity_id,
        "owner_identity_id = ?1 AND conversation_address = ?2",
        address,
    )?;
    purge_conversation_history(connection, owner_identity_id, address)?;
    connection.execute(
        "DELETE FROM chat_stream_checkpoint
        WHERE owner_identity_id = ? AND conversation_address = ?",
        params![owner_identity_id, address],
    )?;
    clear_request(connection, owner_identity_id, address)
}

/// Remove the ledger and alias rows of the messages `condition` picks:
/// `?1` is the owner, `?2` the address.
fn forget_messages(
    connection: &Connection,
    owner_identity_id: &str,
    condition: &str,
    address: &str,
) -> Result<(), MobileStoreError> {
    connection.execute(
        &format!(
            "DELETE FROM chat_applied_mutation
            WHERE owner_identity_id = ?1 AND (session_id, handle) IN (
                SELECT session_id, handle FROM chat_message WHERE {condition}
            )"
        ),
        params![owner_identity_id, address],
    )?;
    connection.execute(
        &format!(
            "DELETE FROM chat_message_alias
            WHERE owner_identity_id = ?1 AND (target_session_id, target_handle) IN (
                SELECT session_id, handle FROM chat_message WHERE {condition}
            )"
        ),
        params![owner_identity_id, address],
    )?;
    Ok(())
}

/// Hold the identity's requests to their quota: each to its newest
/// [`REQUEST_MESSAGES_KEPT`] messages, then whole requests, least recently
/// active first, until at most [`REQUEST_THREADS_KEPT`] hold at most
/// [`REQUEST_BYTES_KEPT`] of text. The most recently active is never
/// evicted. The addresses whose transcripts changed.
pub(super) fn prune_requests(
    connection: &Connection,
    owner_identity_id: &str,
) -> Result<Vec<String>, MobileStoreError> {
    let mut changed = Vec::new();
    // Least recently active first: the last message, or when the request
    // was first seen if it has none.
    let threads = connection
        .prepare(
            "SELECT r.conversation_address,
                (SELECT COUNT(*) FROM chat_message m
                    WHERE m.owner_identity_id = r.owner_identity_id
                        AND m.conversation_address = r.conversation_address),
                COALESCE((SELECT MAX(m.created_at_ms) FROM chat_message m
                    WHERE m.owner_identity_id = r.owner_identity_id
                        AND m.conversation_address = r.conversation_address),
                    r.first_seen_at_ms) AS active_at_ms
            FROM message_request r
            WHERE r.owner_identity_id = ?
            ORDER BY active_at_ms ASC, r.conversation_address ASC",
        )?
        .query_map(params![owner_identity_id], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let keeps = format!(
        "owner_identity_id = ?1 AND conversation_address = ?2 AND rowid NOT IN (
            SELECT rowid FROM chat_message
            WHERE owner_identity_id = ?1 AND conversation_address = ?2
            ORDER BY created_at_ms DESC, rowid DESC
            LIMIT {REQUEST_MESSAGES_KEPT}
        )"
    );
    for (address, messages) in &threads {
        if *messages <= REQUEST_MESSAGES_KEPT {
            continue;
        }
        forget_messages(connection, owner_identity_id, &keeps, address)?;
        connection.execute(
            &format!(
                "DELETE FROM chat_delivery_fragment
                WHERE owner_identity_id = ?1 AND (session_id, handle) IN (
                    SELECT delivery_session_id, delivery_handle FROM chat_message
                    WHERE {keeps}
                )"
            ),
            params![owner_identity_id, address],
        )?;
        connection.execute(
            &format!("DELETE FROM chat_message WHERE {keeps}"),
            params![owner_identity_id, address],
        )?;
        changed.push(address.clone());
    }
    let mut sized = Vec::with_capacity(threads.len());
    for (address, _) in threads {
        let bytes: i64 = connection.query_row(
            "SELECT COALESCE(SUM(length(CAST(body AS BLOB))), 0) FROM chat_message
            WHERE owner_identity_id = ? AND conversation_address = ?",
            params![owner_identity_id, address],
            |row| row.get(0),
        )?;
        sized.push((address, bytes));
    }
    let mut kept = sized.len();
    let mut bytes: i64 = sized.iter().map(|(_, bytes)| bytes).sum();
    // The last is the most recently active, and stays.
    let evictable = sized.len().saturating_sub(1);
    for (address, size) in sized.into_iter().take(evictable) {
        if kept <= REQUEST_THREADS_KEPT && bytes <= REQUEST_BYTES_KEPT {
            break;
        }
        delete_thread(connection, owner_identity_id, &address)?;
        kept -= 1;
        bytes -= size;
        if !changed.contains(&address) {
            changed.push(address);
        }
    }
    Ok(changed)
}

/// When `opened` new requests, whether to tell the user: not within
/// [`REQUEST_NOTIFY_GAP_MS`] of the last time. When it is, records `now_ms`
/// as that time and answers how many requests hold unread messages.
pub(super) fn request_notice(
    connection: &Connection,
    owner_identity_id: &str,
    now_ms: i64,
    opened: bool,
) -> Result<Option<u32>, MobileStoreError> {
    if !opened {
        return Ok(None);
    }
    let last: Option<i64> = connection
        .query_row(
            "SELECT last_notified_at_ms FROM request_notice WHERE owner_identity_id = ?",
            params![owner_identity_id],
            |row| row.get(0),
        )
        .optional()?;
    if last.is_some_and(|last| now_ms.saturating_sub(last) < REQUEST_NOTIFY_GAP_MS) {
        return Ok(None);
    }
    connection.execute(
        "INSERT INTO request_notice (owner_identity_id, last_notified_at_ms) VALUES (?, ?)
        ON CONFLICT(owner_identity_id) DO UPDATE SET last_notified_at_ms = excluded.last_notified_at_ms",
        params![owner_identity_id, now_ms],
    )?;
    let unread: i64 = connection.query_row(
        "SELECT COUNT(*) FROM message_request r
        WHERE r.owner_identity_id = ? AND EXISTS (
            SELECT 1 FROM chat_message m
            WHERE m.owner_identity_id = r.owner_identity_id
                AND m.conversation_address = r.conversation_address
                AND m.direction = 0 AND m.deleted = 0 AND m.presence = 0
                AND m.is_reaction = 0 AND m.silent = 0
                AND m.created_at_ms > r.last_read_at_ms
        )",
        params![owner_identity_id],
        |row| row.get(0),
    )?;
    Ok(Some(u32::try_from(unread.max(1)).unwrap_or(u32::MAX)))
}

/// Hold every identity's requests to their quota, as after a batch.
pub(super) fn sweep_requests(connection: &Connection) -> Result<(), MobileStoreError> {
    let owners = connection
        .prepare("SELECT DISTINCT owner_identity_id FROM message_request")?
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for owner in owners {
        prune_requests(connection, &owner)?;
    }
    Ok(())
}

fn list_requests(
    connection: &Connection,
    owner_identity_id: &str,
) -> Result<Vec<MobileStoredMessageRequestRecord>, MobileStoreError> {
    let mut statement = connection.prepare(&format!(
        "SELECT c.conversation_address, c.sender_address, c.first_seen_at_ms,
            c.last_read_at_ms,
            (SELECT h.sender_handle FROM chat_message h
                WHERE h.owner_identity_id = c.owner_identity_id
                    AND h.conversation_address = c.conversation_address
                    AND h.direction = 0 AND h.sender_handle IS NOT NULL
                ORDER BY h.created_at_ms DESC, h.rowid DESC LIMIT 1),
            {tail}
        FROM message_request c
        {join}
        WHERE c.owner_identity_id = ?
        ORDER BY COALESCE(lm.created_at_ms, c.first_seen_at_ms) DESC, c.conversation_address",
        tail = tail_columns("c.owner_identity_id", "c.conversation_address"),
        join = tail_join("c.owner_identity_id", "c.conversation_address"),
    ))?;
    let requests = statement
        .query_map(params![owner_identity_id], |row| {
            let (last_message, unread_count) = conversation_tail(row, 5)?;
            Ok(MobileStoredMessageRequestRecord {
                conversation_address: row.get(0)?,
                sender_address: row.get(1)?,
                first_seen_at_ms: row.get(2)?,
                last_read_at_ms: row.get(3)?,
                sender_handle: row.get(4)?,
                last_message,
                unread_count,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(requests)
}

impl MobileAppStore {
    /// The identity's requests, most recently active first.
    pub(crate) fn message_requests(
        &self,
        owner_identity_id: &str,
    ) -> Result<Vec<MobileStoredMessageRequestRecord>, MobileStoreError> {
        list_requests(&self.connection(), owner_identity_id)
    }

    /// Whether a request is kept under `address`.
    pub(crate) fn has_message_request(
        &self,
        owner_identity_id: &str,
        address: &str,
    ) -> Result<bool, MobileStoreError> {
        is_request(&self.connection(), owner_identity_id, address)
    }

    /// The address of every sender the identity accepts, its own among
    /// them, in one read.
    pub(crate) fn accepted_senders(
        &self,
        owner_identity_id: &str,
    ) -> Result<Vec<String>, MobileStoreError> {
        accepted_senders(&self.connection(), owner_identity_id)
    }

    /// How many requests the identity holds.
    pub(crate) fn message_request_count(
        &self,
        owner_identity_id: &str,
    ) -> Result<u32, MobileStoreError> {
        let count: i64 = self.connection().query_row(
            "SELECT COUNT(*) FROM message_request WHERE owner_identity_id = ?",
            params![owner_identity_id],
            |row| row.get(0),
        )?;
        Ok(u32::try_from(count).unwrap_or(u32::MAX))
    }

    /// Mark a request read as of `read_at_ms`, never moving it back.
    /// Whether it changed; an address with no request changes nothing.
    pub(crate) fn mark_message_request_read(
        &self,
        owner_identity_id: &str,
        address: &str,
        read_at_ms: i64,
    ) -> Result<bool, MobileStoreError> {
        Ok(self.connection().execute(
            "UPDATE message_request SET last_read_at_ms = ?1
            WHERE owner_identity_id = ?2 AND conversation_address = ?3
                AND last_read_at_ms < ?1",
            params![read_at_ms, owner_identity_id, address],
        )? > 0)
    }

    /// Delete the request under `address` and everything kept under it.
    /// Whether there was one.
    pub(crate) fn delete_message_request(
        &self,
        owner_identity_id: &str,
        address: &str,
    ) -> Result<bool, MobileStoreError> {
        self.erase(|transaction| {
            if !is_request(transaction, owner_identity_id, address)? {
                return Ok(false);
            }
            delete_thread(transaction, owner_identity_id, address)?;
            Ok(true)
        })
    }

    /// Delete every request of the identity, as
    /// [`Self::delete_message_request`] does each. The addresses deleted.
    pub(crate) fn delete_all_message_requests(
        &self,
        owner_identity_id: &str,
    ) -> Result<Vec<String>, MobileStoreError> {
        self.erase(|transaction| {
            let addresses = transaction
                .prepare(
                    "SELECT conversation_address FROM message_request
                    WHERE owner_identity_id = ?",
                )?
                .query_map(params![owner_identity_id], |row| row.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            for address in &addresses {
                delete_thread(transaction, owner_identity_id, address)?;
            }
            Ok(addresses)
        })
    }

    /// Keep a staged transcript under `address` as a request from `sender`,
    /// first seen at `first_seen_at_ms`. A sender already accepted, as one
    /// the user started a conversation with is, keeps no request.
    pub(crate) fn seed_staged_request(
        &self,
        owner_identity_id: &str,
        address: &str,
        sender: &str,
        first_seen_at_ms: i64,
    ) -> Result<(), MobileStoreError> {
        self.write(|transaction| {
            if accepts(transaction, owner_identity_id, sender)? {
                return Ok(());
            }
            open_request(
                transaction,
                owner_identity_id,
                address,
                sender,
                first_seen_at_ms,
            )?;
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests;
