//! The derived-value cache: for each stored group, its short group ID and
//! its conversation address. Neither is secret, so the policy pass works
//! from these instead of reading keys. A key is read only to derive
//! them, and to register a phone-joined group with the session.
//!
//! `refresh_groups` is the one path from the group rows to the
//! session: bootstrap, the pass and every group command go through it.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use super::worker::Worker;
use crate::mobile_mesh::{MobileGroupRegistrationRecord, MobileMeshSession};
use crate::secret_vault::SecretVaultError;
use crate::{MobileMeshError, MobileWellKnownGroup, well_known_group};

/// What a group's key derives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct DerivedGroup {
    /// What the radio's tables name the group by.
    pub(super) short_group_id: Vec<u8>,
    pub(super) conversation_address: String,
    pub(super) emergency: bool,
    pub(super) joined_phone: bool,
    /// Registered with the session, under the routing it holds. Only a
    /// phone-joined group is.
    registered: Option<Routing>,
}

/// How far, and where, a group's traffic is let travel, as the session
/// holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Routing {
    pub(super) max_flood_hops: Option<u8>,
    pub(super) region_code: Option<Vec<u8>>,
}

#[derive(Debug, Default)]
pub(super) struct GroupCache {
    /// By group record ID.
    entries: BTreeMap<String, DerivedGroup>,
    /// A phone-joined group is missing (its key would not load, or its
    /// registration failed), or a refused command's rollback wrote behind
    /// the cache. Retried on the next trigger.
    pub(super) incomplete: bool,
    /// Some key could not be read because the vault is locked, which
    /// passes: what waits on the groups waits for it. A failure that
    /// will not pass (a full table, a vault error) is only retried.
    pub(super) locked: bool,
    /// What the session was last told about silent tests: `None` until it
    /// is told anything.
    pub(super) silent_tests_in: Option<Option<String>>,
}

impl GroupCache {
    pub(super) fn clear(&mut self) {
        *self = Self::default();
    }

    pub(super) fn conversation_address(&self, group_record_id: &str) -> Option<String> {
        self.entries
            .get(group_record_id)
            .map(|group| group.conversation_address.clone())
    }

    /// The group whose conversation `address` is, when its key was read.
    pub(super) fn group_at(&self, address: &str) -> Option<String> {
        self.entries
            .iter()
            .find(|(_, group)| group.conversation_address == address)
            .map(|(id, _)| id.clone())
    }

    pub(super) fn short_group_id(&self, group_record_id: &str) -> Option<Vec<u8>> {
        self.entries
            .get(group_record_id)
            .map(|group| group.short_group_id.clone())
    }

    /// The routing a group is registered with the session under, when it
    /// is.
    #[cfg(test)]
    pub(super) fn registered_routing(&self, group_record_id: &str) -> Option<Routing> {
        self.entries
            .get(group_record_id)
            .and_then(|group| group.registered.clone())
    }

    fn emergency_address(&self) -> Option<String> {
        self.entries
            .values()
            .find(|group| group.emergency && group.joined_phone)
            .map(|group| group.conversation_address.clone())
    }
}

/// Where one stored group stands after a refresh.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum GroupState {
    /// Phone-joined and held by the session, under its stored ceiling.
    Registered,
    /// The session's table is full.
    Full,
    /// The vault is locked.
    Locked,
    /// The key is gone, malformed, or the vault failed.
    KeyFailed,
    /// The session would not take it for another reason, which it gave.
    Failed(MobileMeshError),
    /// Stored, but the phone has not joined it.
    NotJoined,
    /// Not stored.
    Gone,
}

/// What one refresh found.
#[derive(Debug, Default)]
pub(super) struct GroupReport {
    /// The session changed under the refresh, which stopped: nothing it
    /// found is kept.
    pub(super) stale: bool,
    states: HashMap<String, GroupState>,
}

impl GroupReport {
    pub(super) fn state(&self, group_record_id: &str) -> GroupState {
        self.states
            .get(group_record_id)
            .copied()
            .unwrap_or(GroupState::Gone)
    }

    /// A report that found `state` for one group.
    #[cfg(test)]
    pub(super) fn of(group_record_id: &str, state: GroupState) -> Self {
        Self {
            stale: false,
            states: HashMap::from([(group_record_id.to_owned(), state)]),
        }
    }
}

/// Whether `session` is still `captured`: a refresh that resumes after the
/// session went (a stop, an erase) must not refill the cache they cleared.
fn same_session(
    captured: &Arc<MobileMeshSession>,
    session: Option<&Arc<MobileMeshSession>>,
) -> bool {
    session.is_some_and(|session| Arc::ptr_eq(captured, session))
}

impl Worker {
    /// A refused join or rejoin took its write back after the refresh it
    /// ran, so the cache and the session may still hold what it wrote: the
    /// next pass refreshes again.
    pub(super) fn rolled_back_group(&self) {
        self.groups.borrow_mut().incomplete = true;
    }

    /// Bring the cache and the session up to date with the store: derive
    /// each group the cache lacks, register each phone-joined one the
    /// session lacks or holds under another ceiling, take those left or
    /// gone out of the session, and forget the gone. One refresh at a
    /// time.
    pub(super) async fn refresh_groups(&self) -> GroupReport {
        self.refresh_groups_holding(None).await
    }

    /// As `refresh_groups`, with `held`'s key already in hand, so a
    /// group just stored is not read back from the vault.
    pub(super) async fn refresh_groups_holding(&self, held: Option<(&str, &[u8])>) -> GroupReport {
        let _refresh = self.group_refresh.lock().await;
        let mut report = GroupReport::default();
        let Some(owner) = self.owner() else {
            return report;
        };
        // Gone already (a stop, an erase under way): as stale as one that
        // goes during the refresh.
        let Some(session) = self.session() else {
            report.stale = true;
            return report;
        };
        let rows = match self.store.groups(owner) {
            Ok(rows) => rows,
            Err(error) => {
                log::warn!(error:? = error; "groups could not be read");
                self.groups.borrow_mut().incomplete = true;
                return report;
            }
        };
        let mut complete = true;
        let mut locked = false;

        // Those left or gone leave the session first, by address: the
        // session holds their keys, so none is read.
        let leaving: Vec<(String, String)> = self
            .groups
            .borrow()
            .entries
            .iter()
            .filter(|(id, group)| {
                group.registered.is_some()
                    && !rows.iter().any(|row| &row.id == *id && row.joined_phone)
            })
            .map(|(id, group)| (id.clone(), group.conversation_address.clone()))
            .collect();
        if !leaving.is_empty() {
            let addresses = leaving.iter().map(|(_, address)| address.clone()).collect();
            let removed = session.remove_groups_by_address(addresses).await;
            if !same_session(&session, self.session().as_ref()) {
                report.stale = true;
                return report;
            }
            match removed {
                Ok(()) => {
                    let mut cache = self.groups.borrow_mut();
                    for (id, _) in &leaving {
                        if let Some(entry) = cache.entries.get_mut(id) {
                            entry.registered = None;
                        }
                    }
                }
                Err(error) => {
                    log::warn!(error:? = error; "a group could not leave the session");
                    complete = false;
                }
            }
        }
        // A group still held keeps its entry until it has left.
        self.groups
            .borrow_mut()
            .entries
            .retain(|id, group| group.registered.is_some() || rows.iter().any(|row| &row.id == id));

        for row in rows {
            let routing = Routing {
                max_flood_hops: row.max_flood_hops,
                region_code: row.region_code.clone(),
            };
            let wanted = {
                let mut cache = self.groups.borrow_mut();
                match cache.entries.get_mut(&row.id) {
                    Some(entry) => {
                        entry.joined_phone = row.joined_phone;
                        row.joined_phone && entry.registered.as_ref() != Some(&routing)
                    }
                    // A group the phone has left needs no key.
                    None => row.joined_phone,
                }
            };
            if !wanted {
                // Left, or held under its routing already.
                let state = if row.joined_phone {
                    GroupState::Registered
                } else {
                    GroupState::NotJoined
                };
                report.states.insert(row.id.clone(), state);
                continue;
            }
            let key = match held {
                Some((id, key)) if id == row.id => Ok(Some(key.to_vec())),
                _ => self.vault.load(row.id.clone()),
            };
            let key = match key {
                Ok(Some(key)) => key,
                // Nothing to retry: the key is gone for good.
                Ok(None) => {
                    log::warn!("a stored group has no key in the vault");
                    report.states.insert(row.id.clone(), GroupState::KeyFailed);
                    continue;
                }
                Err(SecretVaultError::Unavailable) => {
                    complete = false;
                    locked = true;
                    report.states.insert(row.id.clone(), GroupState::Locked);
                    continue;
                }
                Err(error) => {
                    log::warn!(error:? = error; "a group's key would not load");
                    complete = false;
                    report.states.insert(row.id.clone(), GroupState::KeyFailed);
                    continue;
                }
            };
            let known = self.groups.borrow().entries.contains_key(&row.id);
            if !known {
                let (Ok(short_group_id), Ok(conversation_address)) = (
                    crate::short_group_id(key.clone()),
                    crate::group_conversation_address(key.clone()),
                ) else {
                    log::warn!("a stored group key is malformed");
                    report.states.insert(row.id.clone(), GroupState::KeyFailed);
                    continue;
                };
                let emergency = well_known_group(row.canonical_name.clone())
                    .is_some_and(|known| known.group == MobileWellKnownGroup::Emergency);
                self.groups.borrow_mut().entries.insert(
                    row.id.clone(),
                    DerivedGroup {
                        short_group_id,
                        conversation_address,
                        emergency,
                        joined_phone: row.joined_phone,
                        registered: None,
                    },
                );
                // Where tests arrive silently goes before EMERGENCY can carry
                // one, or the first would be stored as audible.
                if emergency {
                    self.push_silent_tests();
                }
            }
            // One at a time, so a full table keeps what fit. A group
            // held already is registered again under its new routing.
            let registered = session
                .register_groups(vec![MobileGroupRegistrationRecord {
                    key,
                    max_flood_hops: routing.max_flood_hops,
                    region_code: routing.region_code.clone(),
                }])
                .await;
            if !same_session(&session, self.session().as_ref()) {
                report.stale = true;
                return report;
            }
            let state = match registered {
                Ok(()) => {
                    if let Some(entry) = self.groups.borrow_mut().entries.get_mut(&row.id) {
                        entry.registered = Some(routing);
                    }
                    GroupState::Registered
                }
                Err(error) => {
                    log::warn!(error:? = error; "a group could not be registered");
                    complete = false;
                    match error {
                        MobileMeshError::GroupCapacity => GroupState::Full,
                        MobileMeshError::InvalidGroupKey => GroupState::KeyFailed,
                        error => GroupState::Failed(error),
                    }
                }
            };
            report.states.insert(row.id.clone(), state);
        }
        let mut cache = self.groups.borrow_mut();
        cache.incomplete = !complete;
        cache.locked = locked;
        drop(cache);
        self.push_silent_tests();
        report
    }

    /// Where tests should arrive silently: EMERGENCY's conversation, unless
    /// the user asked to be told of them.
    pub(super) fn silent_tests_address(&self) -> Option<String> {
        if self.test_message_alerts() {
            return None;
        }
        self.groups.borrow().emergency_address()
    }

    /// Record that the session was given the current silent-tests address.
    pub(super) fn silent_tests_pushed(&self) {
        let address = self.silent_tests_address();
        self.groups.borrow_mut().silent_tests_in = Some(address);
    }

    /// Tell the session where tests arrive silently, when that changed.
    pub(super) fn push_silent_tests(&self) {
        let Some(session) = self.session() else {
            return;
        };
        let address = self.silent_tests_address();
        if self.groups.borrow().silent_tests_in.as_ref() == Some(&address) {
            return;
        }
        match session.set_chat_silent_tests_in(address.clone()) {
            Ok(()) => self.groups.borrow_mut().silent_tests_in = Some(address),
            // No chat store yet: the next push tries again.
            Err(error) => log::debug!(error:? = error; "silent tests not pushed"),
        }
    }
}
