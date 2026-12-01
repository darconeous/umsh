//! The core's commands over the phone's groups: join, create, leave,
//! rejoin, the user's settings, the conversation and the invitation.
//!
//! The store is written first, then the reconciler brings the session in
//! step (`refresh_groups`); no command registers or removes a group
//! itself. A join, a create or a rejoin that the session refuses is rolled
//! back, and says why. Only membership and ceiling changes reconcile: the
//! alias and the notifications flag derive nothing. A key is read only
//! where the command needs it, and never leaves the core but in a private
//! group's invitation, which is the key.

use super::bootstrap::{is_public, random_uuid};
use super::chat::is_emergency_group;
use super::groups::{GroupCache, GroupReport, GroupState};
use super::peers::trimmed;
use super::records::{MobileAppChangesRecord, MobileAppJoinedGroupRecord};
use super::worker::Worker;
use super::{MobileAppCore, MobileAppError};
use crate::store::{MobileStoredGroupKind, MobileStoredGroupRecord};
use crate::{
    GroupKindRecord, GroupPreviewRecord, MobileError, MobileWellKnownGroup, SecretVaultError,
    well_known_group,
};

/// The most hops a group's messages may flood (`umsh_mac::MAX_FLOOD_HOPS`).
const MAX_FLOOD_HOPS: u8 = umsh_mac::MAX_FLOOD_HOPS;

/// A group invitation (a `umsh:` URI) or a group's name, parsed.
pub(super) fn parse_group_input(input: &str) -> Result<GroupPreviewRecord, MobileAppError> {
    let input = input.trim();
    if input.is_empty() {
        return Err(MobileError::InvalidUri.into());
    }
    let is_uri = input
        .get(..5)
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("umsh:"));
    Ok(if is_uri {
        crate::inspect_group_uri(input.to_owned())?
    } else {
        crate::inspect_group_name(input.to_owned())?
    })
}

/// What a group command answers for where the group stands after its
/// reconcile, when it needed it phone-joined and held by the session.
fn joined(report: &GroupReport, id: &str) -> Result<(), MobileAppError> {
    if report.stale {
        return Err(MobileAppError::NotRunning);
    }
    match report.state(id) {
        GroupState::Registered => Ok(()),
        GroupState::Full => Err(MobileAppError::GroupTableFull),
        GroupState::Locked => Err(MobileAppError::Vault {
            error: SecretVaultError::Unavailable,
        }),
        GroupState::KeyFailed => Err(MobileAppError::Vault {
            error: SecretVaultError::Failed,
        }),
        // The session's own reason. Registering sends nothing, so a reason
        // with no code of its own is a refused request, not `SendFailed`.
        GroupState::Failed(error) => Err(match super::mesh_error(error) {
            MobileAppError::SendFailed => MobileAppError::InvalidRequest,
            other => other,
        }),
        GroupState::NotJoined | GroupState::Gone => Err(MobileAppError::NotFound),
    }
}

fn groups_changed(conversations: bool) -> MobileAppChangesRecord {
    MobileAppChangesRecord {
        groups_changed: true,
        conversations_changed: conversations,
        ..MobileAppChangesRecord::default()
    }
}

/// Whether the protocol fixes the group's ceiling.
fn is_well_known(group: &MobileStoredGroupRecord) -> bool {
    well_known_group(group.canonical_name.clone()).is_some()
}

impl Worker {
    /// The owner's group, or `NotFound`.
    fn stored_group(&self, id: &str) -> Result<(String, MobileStoredGroupRecord), MobileAppError> {
        let owner = self.owner().ok_or(MobileAppError::NoOwner)?;
        let group = self
            .store
            .group_by_id(&owner, id)?
            .ok_or(MobileAppError::NotFound)?;
        Ok((owner, group))
    }

    async fn join_group(
        &self,
        preview: GroupPreviewRecord,
        alias: Option<String>,
        open_conversation: bool,
    ) -> Result<MobileAppJoinedGroupRecord, MobileAppError> {
        if preview
            .max_flood_hops
            .is_some_and(|hops| hops > MAX_FLOOD_HOPS)
        {
            return Err(MobileAppError::InvalidRequest);
        }
        let owner = self.owner().ok_or(MobileAppError::NoOwner)?;
        let digest = crate::group_key_digest(preview.key.clone());
        // The lookup and a new group's insert have no await between, so
        // a second join of the same key finds the first's row.
        let group_record_id = match self.store.group(owner.clone(), digest.clone())? {
            Some(held) => {
                self.join_held(held.clone(), &preview, trimmed(alias))
                    .await?;
                held.id
            }
            None => {
                self.join_new(&owner, &preview, &digest, trimmed(alias))
                    .await?
            }
        };
        let conversation_address = if open_conversation {
            Some(self.open_conversation(&owner, &group_record_id).await?)
        } else {
            None
        };
        Ok(MobileAppJoinedGroupRecord {
            group_record_id,
            conversation_address,
        })
    }

    /// A key the phone already holds: rejoined if it was left, then given
    /// the alias, and the region and ceiling the invitation names where
    /// the group has none.
    async fn join_held(
        &self,
        held: MobileStoredGroupRecord,
        preview: &GroupPreviewRecord,
        alias: Option<String>,
    ) -> Result<(), MobileAppError> {
        if !held.joined_phone {
            self.rejoin(&held).await?;
        }
        if alias.is_some() {
            self.store.set_group_alias(&held.id, alias)?;
        }
        // `EMERGENCY` takes no region, and loses one stored before that rule.
        let region = if is_emergency_group(&held) {
            None
        } else {
            held.region_code.clone().or_else(|| preview.region.clone())
        };
        let hops = if is_well_known(&held) {
            held.max_flood_hops
        } else {
            held.max_flood_hops.or(preview.max_flood_hops)
        };
        let routed = region != held.region_code || hops != held.max_flood_hops;
        if routed {
            self.store.set_group_routing(&held.id, region, hops)?;
        }
        self.committed(groups_changed(false));
        // A rejoin reconciled already; routing it lacked, or a group
        // joined all along, reconciles here. Never `Ok` for a row a
        // concurrent rollback deleted.
        if held.joined_phone || routed {
            let report = self.refresh_groups().await;
            joined(&report, &held.id)?;
        }
        Ok(())
    }

    /// A key the phone does not hold: to the vault first, then the row,
    /// then the session. A refusal takes the row and the key back.
    async fn join_new(
        &self,
        owner: &str,
        preview: &GroupPreviewRecord,
        digest: &str,
        alias: Option<String>,
    ) -> Result<String, MobileAppError> {
        let id = random_uuid();
        let now_ms = self.clock.now_ms();
        self.vault.store(id.clone(), preview.key.clone())?;
        let inserted = self.store.insert_group(
            MobileStoredGroupRecord {
                id: id.clone(),
                owner_identity_id: owner.to_owned(),
                kind: match preview.kind {
                    GroupKindRecord::Public => MobileStoredGroupKind::Public,
                    GroupKindRecord::PrivateKey => MobileStoredGroupKind::PrivateKey,
                },
                canonical_name: preview.canonical_name.clone(),
                name: preview.display_name.clone(),
                alias,
                group_hint_hex: crate::mobile_chat::hex(&preview.group_hint),
                tint: preview.tint.clone(),
                region_code: preview
                    .region
                    .clone()
                    // `EMERGENCY` takes no region.
                    .filter(|_| {
                        !well_known_group(preview.canonical_name.clone())
                            .is_some_and(|known| known.group == MobileWellKnownGroup::Emergency)
                    }),
                max_flood_hops: preview.max_flood_hops,
                joined_phone: true,
                joined_device: false,
                // A group the user joined or created notifies; only the
                // built-ins start muted.
                notifications_enabled: true,
                joined_at_ms: Some(now_ms),
            },
            digest.to_owned(),
            now_ms,
        );
        if let Err(error) = inserted {
            if let Err(error) = self.vault.delete(id.clone()) {
                log::warn!(error:? = error; "a group's key outlived its failed join");
            }
            return Err(error.into());
        }
        let report = self.refresh_groups_holding(Some((&id, &preview.key))).await;
        if let Err(error) = joined(&report, &id) {
            if let Err(error) = self.store.delete_group(id.clone()) {
                log::warn!(error:? = error; "a refused group's row was not taken back");
            }
            if let Err(error) = self.vault.delete(id) {
                log::warn!(error:? = error; "a refused group's key was not taken back");
            }
            // The pass may have sent the key to the radio meanwhile.
            self.rolled_back_group();
            self.committed(groups_changed(false));
            return Err(error);
        }
        self.committed(groups_changed(false));
        Ok(id)
    }

    /// Join a left group again. A refusal clears the flag again and says
    /// why. Public's conversation returns with Public.
    async fn rejoin(&self, group: &MobileStoredGroupRecord) -> Result<(), MobileAppError> {
        self.store
            .set_group_joined_phone(&group.id, true, self.clock.now_ms())?;
        let report = self.refresh_groups().await;
        if let Err(error) = joined(&report, &group.id) {
            if let Err(error) =
                self.store
                    .set_group_joined_phone(&group.id, false, self.clock.now_ms())
            {
                log::warn!(error:? = error; "a refused rejoin was not taken back");
            }
            self.rolled_back_group();
            self.committed(groups_changed(false));
            return Err(error);
        }
        let opened = is_public(group) && self.ensure_public_conversation(&group.owner_identity_id);
        self.committed(groups_changed(opened));
        Ok(())
    }

    async fn rejoin_group(&self, id: String) -> Result<(), MobileAppError> {
        let (_, group) = self.stored_group(&id)?;
        if group.joined_phone {
            return Ok(());
        }
        self.rejoin(&group).await
    }

    async fn create_private_group(&self, name: String) -> Result<String, MobileAppError> {
        let owner = self.owner().ok_or(MobileAppError::NoOwner)?;
        let key = crate::generate_group_key();
        let preview = GroupPreviewRecord {
            kind: GroupKindRecord::PrivateKey,
            canonical_name: None,
            group_hint: crate::derive_group_hint(key.clone())?,
            tint: crate::derive_group_tint(key.clone())?,
            key,
            display_name: Some(name),
            max_flood_hops: None,
            region: None,
        };
        let digest = crate::group_key_digest(preview.key.clone());
        self.join_new(&owner, &preview, &digest, None).await
    }

    async fn leave_group(&self, id: String) -> Result<(), MobileAppError> {
        let (owner, group) = self.stored_group(&id)?;
        let left = self
            .store
            .leave_group(&owner, &group.id)?
            .ok_or(MobileAppError::NotFound)?;
        if left.deleted
            && let Err(error) = self.vault.delete(group.id.clone())
        {
            // Erase takes it.
            log::warn!(error:? = error; "a left group's key stays until erase");
        }
        self.committed(MobileAppChangesRecord {
            groups_changed: true,
            conversations_changed: true,
            transcripts: left.conversation_address.into_iter().collect(),
            ..MobileAppChangesRecord::default()
        });
        // Out of the session by address: no key is read.
        let report = self.refresh_groups().await;
        if report.state(&group.id) == GroupState::Registered {
            log::warn!("a left group is still held by the session");
        }
        Ok(())
    }

    fn set_group_alias(&self, id: String, alias: Option<String>) -> Result<(), MobileAppError> {
        let (_, group) = self.stored_group(&id)?;
        self.store.set_group_alias(&group.id, trimmed(alias))?;
        self.committed(groups_changed(false));
        Ok(())
    }

    fn set_group_notifications(&self, id: String, enabled: bool) -> Result<(), MobileAppError> {
        let (_, group) = self.stored_group(&id)?;
        self.store.set_group_notifications(&group.id, enabled)?;
        self.committed(groups_changed(false));
        Ok(())
    }

    async fn set_group_routing(
        &self,
        id: String,
        region: Option<u16>,
        max_flood_hops: Option<u8>,
    ) -> Result<(), MobileAppError> {
        let (_, group) = self.stored_group(&id)?;
        if max_flood_hops.is_some() && is_well_known(&group) {
            return Err(MobileAppError::InvalidRequest);
        }
        if region.is_some() && is_emergency_group(&group) {
            return Err(MobileAppError::InvalidRequest);
        }
        let region = region.map(|code| code.to_be_bytes().to_vec());
        let routed = region != group.region_code || max_flood_hops != group.max_flood_hops;
        self.store
            .set_group_routing(&group.id, region, max_flood_hops)?;
        self.committed(groups_changed(false));
        // The session restates changed routing. A locked key waits for the
        // pass, which retries.
        if group.joined_phone && routed {
            let report = self.refresh_groups().await;
            if let Err(error) = joined(&report, &group.id) {
                log::info!(error:? = error; "a group's new routing waits");
            }
        }
        Ok(())
    }

    /// A phone-joined group's conversation address: from the cache, or
    /// from one reconcile when its key was never read this session.
    async fn conversation_address(&self, id: &str) -> Result<String, MobileAppError> {
        self.derived(id, GroupCache::conversation_address).await
    }

    /// A group's short group ID, by the same path as its conversation
    /// address.
    async fn short_group_id(&self, id: &str) -> Result<Vec<u8>, MobileAppError> {
        self.derived(id, GroupCache::short_group_id).await
    }

    /// A value the group cache derives from a key: from the cache, or from
    /// one reconcile when the key was never read this session.
    async fn derived<T>(
        &self,
        id: &str,
        read: impl Fn(&GroupCache, &str) -> Option<T>,
    ) -> Result<T, MobileAppError> {
        if let Some(value) = read(&self.groups.borrow(), id) {
            return Ok(value);
        }
        let report = self.refresh_groups().await;
        if let Some(value) = read(&self.groups.borrow(), id) {
            return Ok(value);
        }
        Err(joined(&report, id).err().unwrap_or(MobileAppError::Vault {
            error: SecretVaultError::Failed,
        }))
    }

    /// Open a phone-joined group's conversation, or find it open. A
    /// group left while its address was derived opens none.
    async fn open_conversation(&self, owner: &str, id: &str) -> Result<String, MobileAppError> {
        let address = self.conversation_address(id).await?;
        let opened =
            self.store
                .open_joined_group_conversation(owner, id, &address, self.clock.now_ms())?;
        match opened {
            Some(true) => self.committed(MobileAppChangesRecord {
                conversations_changed: true,
                ..MobileAppChangesRecord::default()
            }),
            Some(false) => {}
            None => {
                self.stored_group(id)?;
                return Err(MobileAppError::InvalidRequest);
            }
        }
        Ok(address)
    }

    async fn open_group_conversation(&self, id: String) -> Result<String, MobileAppError> {
        let (owner, group) = self.stored_group(&id)?;
        if !group.joined_phone {
            return Err(MobileAppError::InvalidRequest);
        }
        self.open_conversation(&owner, &group.id).await
    }

    fn group_invitation(&self, id: String) -> Result<String, MobileAppError> {
        let (_, group) = self.stored_group(&id)?;
        let secret = group.kind == MobileStoredGroupKind::PrivateKey;
        // A Public Group's key is its name's; only a private one's is
        // read.
        let derived_key = group
            .canonical_name
            .clone()
            .filter(|_| !secret)
            .and_then(|name| crate::inspect_group_name(name).ok())
            .map(|preview| preview.key);
        let key = match derived_key {
            Some(key) => key,
            None => self
                .vault
                .load(group.id.clone())?
                .ok_or(MobileAppError::Vault {
                    error: SecretVaultError::Failed,
                })?,
        };
        let fixed = is_well_known(&group);
        // `EMERGENCY` takes no region, so its invitation carries none.
        let region = if is_emergency_group(&group) {
            None
        } else {
            group.region_code.clone()
        };
        // A Public Group's URI names the group, so it carries the name
        // the key is derived from. Its own name travels in that place only
        // when it differs by casing; any other name travels as the display
        // name, as a private group's does.
        let (uri_name, display_name) = match (&group.canonical_name, &group.name) {
            (Some(canonical), Some(name)) if !secret => {
                if name.eq_ignore_ascii_case(canonical) {
                    (Some(name.clone()), None)
                } else {
                    (Some(canonical.clone()), Some(name.clone()))
                }
            }
            (Some(canonical), None) if !secret => (Some(canonical.clone()), None),
            _ => (None, group.name.clone()),
        };
        Ok(crate::format_group_invitation(
            key,
            uri_name,
            display_name,
            if fixed { None } else { group.max_flood_hops },
            region,
        )?)
    }
}

#[uniffi::export]
impl MobileAppCore {
    /// Join a group by invitation (a `umsh:` URI) or by name, as
    /// `preview_group` reads it. A key the phone holds already is
    /// rejoined if it was left, and given the invitation's region and
    /// ceiling only where it has none. `alias` empty or `None` keeps the
    /// stored one. With `open_conversation`, its conversation opens too.
    /// A session that holds as many groups as it can is
    /// `GroupTableFull`, and nothing is kept.
    pub async fn join_group(
        &self,
        input: String,
        alias: Option<String>,
        open_conversation: bool,
    ) -> Result<MobileAppJoinedGroupRecord, MobileAppError> {
        let preview = parse_group_input(&input)?;
        self.command(move |worker| async move {
            worker.join_group(preview, alias, open_conversation).await
        })
        .await
    }

    /// Create a private group called `name`, under a new key that never
    /// leaves the core but in its invitation. Answers with its record ID.
    pub async fn create_private_group(&self, name: String) -> Result<String, MobileAppError> {
        let name = name.trim().to_owned();
        if name.is_empty() {
            return Err(MobileAppError::InvalidRequest);
        }
        self.command(move |worker| async move { worker.create_private_group(name).await })
            .await
    }

    /// Leave a group: its conversation and history go, and so do the row
    /// and the key of any but Public and EMERGENCY, which stay to be
    /// joined again.
    pub async fn leave_group(&self, id: String) -> Result<(), MobileAppError> {
        self.command(move |worker| async move { worker.leave_group(id).await })
            .await
    }

    /// Join a left group again. The Public group's chat opens with it.
    pub async fn rejoin_group(&self, id: String) -> Result<(), MobileAppError> {
        self.command(move |worker| async move { worker.rejoin_group(id).await })
            .await
    }

    /// What this user calls a group, trimmed; empty or `None` clears it.
    pub async fn set_group_alias(
        &self,
        id: String,
        alias: Option<String>,
    ) -> Result<(), MobileAppError> {
        self.command(move |worker| async move { worker.set_group_alias(id, alias) })
            .await
    }

    /// Whether a group's conversation may notify.
    pub async fn set_group_notifications(
        &self,
        id: String,
        enabled: bool,
    ) -> Result<(), MobileAppError> {
        self.command(move |worker| async move { worker.set_group_notifications(id, enabled) })
            .await
    }

    /// A group's region, at most one for now, and its flood-hop ceiling,
    /// at most 15; `None` is the default. Public and EMERGENCY take no
    /// ceiling: the protocol fixes theirs.
    pub async fn set_group_routing(
        &self,
        id: String,
        regions: Vec<u16>,
        max_flood_hops: Option<u8>,
    ) -> Result<(), MobileAppError> {
        if regions.len() > 1 || max_flood_hops.is_some_and(|hops| hops > MAX_FLOOD_HOPS) {
            return Err(MobileAppError::InvalidRequest);
        }
        let region = regions.first().copied();
        self.command(move |worker| async move {
            worker.set_group_routing(id, region, max_flood_hops).await
        })
        .await
    }

    /// Open a phone-joined group's conversation, or find it open.
    /// Answers with its address.
    pub async fn open_group_conversation(&self, id: String) -> Result<String, MobileAppError> {
        self.command(move |worker| async move { worker.open_group_conversation(id).await })
            .await
    }

    /// The invitation to a group: its name for a Public Group, its key
    /// for a private one, with its region, and its ceiling where the
    /// protocol fixes none. The alias never travels.
    pub async fn group_invitation(&self, id: String) -> Result<String, MobileAppError> {
        self.command(move |worker| async move { worker.group_invitation(id) })
            .await
    }

    /// A group's sixteen-octet short group ID, what names it to a person
    /// comparing two screens. Its group hint is the first two octets.
    pub async fn group_short_id(&self, id: String) -> Result<Vec<u8>, MobileAppError> {
        self.command(move |worker| async move { worker.short_group_id(&id).await })
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MobileMeshError;

    #[test]
    fn a_refused_registration_says_why_and_never_that_it_sent() {
        let answer = |error| joined(&GroupReport::of("c", GroupState::Failed(error)), "c");
        assert_eq!(
            answer(MobileMeshError::SessionUnavailable),
            Err(MobileAppError::NotRunning)
        );
        assert_eq!(
            answer(MobileMeshError::InvalidRequest),
            Err(MobileAppError::InvalidRequest)
        );
        assert_eq!(
            answer(MobileMeshError::OperationInProgress),
            Err(MobileAppError::InvalidRequest)
        );
    }
}
