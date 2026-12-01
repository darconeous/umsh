//! Groups: joining one by its name or by an invitation, sharing one,
//! and the invitations messages carry.
//!
//! A group joined here is held at once, with its key, and the device is
//! asked to hold it too (`PROP_DEV_GROUP_KEYS`). A group the device
//! will not hold is let go again, and its chat with it when nothing was
//! said there.
//!
//! An invitation is a `umsh:gk:` or `umsh:gs:` URI (`app-text-messages.md`,
//! Group Invitations). A public group goes by the name its key derives
//! from, which is what sharing it gives; a private group by the name its
//! invitation gave it, or by its key's first characters.

use core::fmt::Write as _;

use umsh_core::{GroupKey, ShortGroupId, base58};
use umsh_text::ConversationKey;
use umsh_uri::{GroupParams, UmshUri};
use umsh_ux_communicator::avatar;
use umsh_ux_communicator::model::{self, ChatSummary, GroupEntry, Invite, NodeEvent, ShareUri};
use umsh_ux_communicator::text::SharedText;

use super::{Chats, address};
use crate::ids::ChatId;
use crate::record::{BuiltinGroup, ChatChange, GroupAccess, GroupChange, NAME_MAX, Name, name};
use crate::store::ChatStore;

/// What an invitation to a private group starts with.
const BY_KEY: &str = "umsh:gk:";

/// What an invitation to a public group starts with.
const BY_NAME: &str = "umsh:gs:";

/// A group named or invited to.
pub(crate) struct Found {
    key: GroupKey,
    /// The name it goes by: for a public group, the one its key derives
    /// from.
    name: Name,
    access: GroupAccess,
}

/// A group joined: its chat, and the key and short group ID the device is
/// to hold when it does not yet.
pub(crate) type Joined = (ChatSummary, Option<(GroupKey, ShortGroupId)>);

impl<S: ChatStore> Chats<S> {
    /// The group `text` names: a name, or a whole invitation.
    fn find_group(&self, text: &str) -> Option<Found> {
        let text = text.trim();
        if umsh_uri::strip_scheme(text).is_none() {
            return self.public_group(text);
        }
        match umsh_uri::parse_umsh_str(text).ok()? {
            UmshUri::GroupByName(uri) => {
                self.public_group(&umsh_uri::decode_percent(uri.name).ok()?)
            }
            UmshUri::GroupByKey(uri) => Some(Found {
                key: uri.key,
                name: invited_name(&uri.params).unwrap_or_else(|| default_name(&uri.key)),
                access: GroupAccess::Private,
            }),
            UmshUri::Node(_) => None,
        }
    }

    /// The public group called `text`, when that is a group's name the
    /// store can keep whole.
    fn public_group(&self, text: &str) -> Option<Found> {
        if text.is_empty() || text.len() > NAME_MAX || text.contains(':') {
            return None;
        }
        Some(Found {
            key: (self.crypto.public_group_key)(text)?,
            name: name(text),
            access: GroupAccess::Public,
        })
    }

    /// What `text`, typed as a group's name or invitation, names so far.
    pub fn inspect_group(&self, text: &str) -> GroupEntry {
        let text = text.trim();
        if text.is_empty() {
            return GroupEntry::Empty;
        }
        if let Some(rest) = umsh_uri::strip_scheme(text).and_then(umsh_uri::strip_group_key_kind) {
            let digits = rest.split_once('?').map_or(rest, |(digits, _)| digits);
            let missing = base58::ENCODED_LEN.saturating_sub(digits.len()) as u8;
            if digits.len() > base58::ENCODED_LEN
                || (!digits.is_empty() && base58::prefix_bounds(digits.as_bytes()).is_err())
            {
                return GroupEntry::Invalid;
            }
            return match missing {
                0 if self.find_group(text).is_some() => GroupEntry::Private,
                0 => GroupEntry::Invalid,
                missing => GroupEntry::Partial { missing },
            };
        }
        // An invitation still being typed.
        if BY_KEY.starts_with(text) && !BY_NAME.starts_with(text) {
            return GroupEntry::Partial {
                missing: base58::ENCODED_LEN as u8,
            };
        }
        if BY_NAME.starts_with(text) {
            return GroupEntry::Empty;
        }
        match self.find_group(text) {
            Some(_) => GroupEntry::Public,
            None => GroupEntry::Invalid,
        }
    }

    /// Joins the group `text` names or invites to.
    pub fn add_group(&mut self, text: &str, events: &mut dyn FnMut(NodeEvent)) -> Option<Joined> {
        let found = self.find_group(text)?;
        self.join_found(found, None, events)
    }

    /// Joins the group `invite` invites to, called `shown` here.
    pub fn join(
        &mut self,
        invite: &Invite,
        shown: &str,
        events: &mut dyn FnMut(NodeEvent),
    ) -> Option<Joined> {
        let key = GroupKey(invite.key);
        let invited = name(invite.name.as_str());
        // A public group goes by the name its key derives from, or is
        // private after all.
        let public = invite.access == model::GroupAccess::Public
            && (self.crypto.public_group_key)(&invited).is_some_and(|derived| derived.0 == key.0);
        let found = Found {
            key,
            name: invited,
            access: if public {
                GroupAccess::Public
            } else {
                GroupAccess::Private
            },
        };
        let shown = shown.trim();
        let shown = (!shown.is_empty() && shown != found.name.as_str()).then_some(shown);
        self.join_found(found, shown, events)
    }

    /// Holds the group `found`, called `shown` here when not by its own
    /// name, and keeps its chat. A group the device already holds is
    /// not joined again.
    fn join_found(
        &mut self,
        found: Found,
        shown: Option<&str>,
        events: &mut dyn FnMut(NodeEvent),
    ) -> Option<Joined> {
        self.facade.as_ref()?;
        let short_id = (self.crypto.short_group_id)(&found.key);
        let conversation = ConversationKey::GroupChat { group: short_id };
        let held = self.held.contains(&short_id);
        if held && let Some(chat) = self.store.chat_for(&conversation) {
            self.register(short_id, found.key, events);
            return Some((self.chat(chat.0)?, None));
        }
        let builtin = self.crypto.builtin(&found.key);
        let access = match builtin {
            Some(BuiltinGroup::Emergency) => GroupAccess::Clear,
            _ => found.access,
        };
        let change = GroupChange::Add {
            name: found.name.as_str(),
            access,
            builtin,
        };
        self.store.update_group(&short_id, change).ok()?;
        let kept = self.store.chat_for(&conversation);
        let open = ChatChange::Open {
            conversation,
            name: shown,
        };
        let chat = self.store.update_chat(ChatId(0), open).ok()?;
        self.announce_evicted(events);
        if kept.is_some() && shown.is_some() {
            _ = self.store.update_chat(chat, ChatChange::Rename(shown));
        }
        if !held {
            self.held.push(short_id);
        }
        self.register(short_id, found.key, events);
        events(NodeEvent::ChatChanged(chat.0));
        let summary = self.chat(chat.0)?;
        Some((summary, (!held).then_some((found.key, short_id))))
    }

    /// The device will not hold the group `short_id`: it goes, and its chat
    /// with it when nothing was said there.
    pub fn let_go(&mut self, short_id: ShortGroupId, events: &mut dyn FnMut(NodeEvent)) {
        self.held.retain(|held| *held != short_id);
        if let Some(facade) = &mut self.facade {
            facade.groups_mut().remove(&short_id);
        }
        let conversation = ConversationKey::GroupChat { group: short_id };
        let Some(chat) = self.store.chat_for(&conversation) else {
            return;
        };
        if self.store.messages(chat, None).next().is_some() {
            return;
        }
        if self.store.update_chat(chat, ChatChange::Delete).is_ok() {
            _ = self.store.update_group(&short_id, GroupChange::Remove);
            events(NodeEvent::ChatRemoved(chat.0));
        }
    }

    /// Leaves the group `chat` is in: lets go of it, and of its chat and
    /// the chat's messages. Returns the key and short group ID the device is
    /// to let go of.
    pub fn leave(
        &mut self,
        chat: model::ChatId,
        events: &mut dyn FnMut(NodeEvent),
    ) -> Option<(GroupKey, ShortGroupId)> {
        let ConversationKey::GroupChat { group: short_id } = self.conversation(chat)? else {
            return None;
        };
        let facade = self.facade.as_mut()?;
        let key = facade.groups().key(&short_id)?;
        facade.groups_mut().remove(&short_id);
        self.held.retain(|held| *held != short_id);
        self.store
            .update_chat(ChatId(chat), ChatChange::Delete)
            .ok()?;
        _ = self.store.update_group(&short_id, GroupChange::Remove);
        events(NodeEvent::ChatRemoved(chat));
        Some((key, short_id))
    }

    /// The link that shares the group `chat` is in: its name, for a
    /// public group; else its key, and the name it is shown by when that
    /// fits.
    pub fn share_group(&self, chat: model::ChatId) -> Option<ShareUri> {
        let record = self
            .store
            .chats()
            .flatten()
            .find(|record| record.id.0 == chat)?;
        let ConversationKey::GroupChat { group } = record.conversation else {
            return None;
        };
        let kept = self
            .store
            .groups()
            .flatten()
            .find(|kept| kept.short_group_id == group)?;
        let key = self.facade.as_ref()?.groups().key(&group)?;
        // As long as a share link can be.
        let mut out = [0u8; 96];
        let public = kept.access != GroupAccess::Private
            && (self.crypto.public_group_key)(&kept.name).is_some_and(|derived| derived.0 == key.0);
        let len = if public {
            let canonical = kept.name.to_ascii_lowercase();
            umsh_uri::format_group_name_uri(&canonical, &mut out).ok()?
        } else {
            let shown = record.name.as_deref().unwrap_or(kept.name.as_str());
            let params = GroupParams {
                display_name: Some(shown),
                max_flood_hops: None,
                region: None,
                raw_query: None,
            };
            umsh_uri::format_group_key_uri_with_params(&key, &params, &mut out)
                .or_else(|_| umsh_uri::format_group_key_uri(&key, &mut out))
                .ok()?
        };
        ShareUri::try_from(core::str::from_utf8(&out[..len]).ok()?).ok()
    }

    /// The invitation `text` is, when the whole of it is one.
    pub(super) fn invite_in(&self, text: &str) -> Option<Invite> {
        let text = text.trim();
        if !umsh_uri::strip_scheme(text).is_some_and(|rest| {
            umsh_uri::strip_group_key_kind(rest).is_some()
                || umsh_uri::strip_group_name_kind(rest).is_some()
        }) {
            return None;
        }
        let found = self.find_group(text)?;
        let short_id = (self.crypto.short_group_id)(&found.key);
        let builtin = self
            .crypto
            .builtin(&found.key)
            .map(|builtin| match builtin {
                BuiltinGroup::Public => avatar::BuiltinGroup::Public,
                BuiltinGroup::Emergency => avatar::BuiltinGroup::Emergency,
            });
        let shown = match self.crypto.builtin(&found.key) {
            Some(builtin) => builtin.name(),
            None => found.name.as_str(),
        };
        Some(Invite {
            name: SharedText::new(self.heap, shown)?,
            builtin,
            tint: [short_id.0[0], short_id.0[1], short_id.0[2]],
            access: match found.access {
                GroupAccess::Public => model::GroupAccess::Public,
                GroupAccess::Private => model::GroupAccess::Private,
                GroupAccess::Clear => model::GroupAccess::Clear,
            },
            key: found.key.0,
        })
    }
}

/// The name an invitation gives its group, when it gives one that is
/// not blank.
fn invited_name(params: &GroupParams<'_>) -> Option<Name> {
    let given = umsh_uri::decode_percent(params.display_name?).ok()?;
    let given = given.trim();
    (!given.is_empty()).then(|| name(given))
}

/// What a private group goes by without a name of its own.
pub(super) fn default_name(key: &GroupKey) -> Name {
    let mut name = Name::new();
    let encoded = address(&key.0);
    _ = write!(name, "Group {}", encoded.get(..4).unwrap_or_default());
    name
}
