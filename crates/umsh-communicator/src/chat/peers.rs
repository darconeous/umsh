//! Peers: the nodes the chats hear from, the ones the device keeps
//! (`PROP_DEV_PEERS`), and what the interface asks of them.
//!
//! The store keeps who a node says it is and whether it is saved. How it
//! was last heard—how far, how strongly, how long ago on the board's
//! clock—is kept here, in memory, for the nodes heard most recently.

use core::fmt::Write as _;

use umsh_core::{NodeHint, PublicKey, RepeaterHint, base58};
use umsh_mac::SendOptions;
use umsh_node::{IdentityUpdate, NodeCapabilities, NodeIdentityPayload, NodeRole, PING_MIC_SIZE};
use umsh_node::{PfsEndReason, PfsFailure};
use umsh_text::node_adapter::{RxSummary, group_reach, with_flood_reach};
use umsh_text::{ConversationKey, SenderScope};
use umsh_uri::UmshUri;
use umsh_ux_communicator::avatar::{AvatarStyle, PeerShape};
use umsh_ux_communicator::heapless::{String, Vec};
use umsh_ux_communicator::model::{
    self, Age, Card, ChatSummary, Contact, ContactUri, Heard, MAX_HEARD, Member, NodeEvent,
    PeerDetail, PeerEntry, PeerSummary, RetiredSecrecy, SecrecyOutcome, SecrecyStatus, SecrecyView,
    Sender, word_match,
};
use umsh_ux_communicator::text::SharedText;

use super::places::advertised_at;
use super::{Chats, FLOOD_HOPS, address, cut, unnamed_member};
use crate::ids::{ChatId, MessageId, PeerId};
use crate::record::{ChatChange, IDENTITY_MAX, PeerChange, PeerFilter, PeerRecord, StoreError};
use crate::store::ChatStore;
use crate::task::{Command, Secrecy, SecrecyRead};

/// How many peers' last session with forward secrecy is remembered.
const SECRECY_LAST: usize = 16;

/// How many nodes' links are kept. Past it, the one heard longest ago
/// goes.
const LINKS_KEPT: usize = 64;

/// How long a link says where a node is. Past it, how far away the node
/// is and how strongly it came in are no longer shown, until it is heard
/// again.
const LINK_FRESH_MS: u64 = 30 * 60 * 1_000;

/// How long a node goes unheard before hearing it may change which nodes
/// the map admits: its narrowest recency.
const QUIET_MS: u64 = match model::Recency::Hour.minutes() {
    Some(minutes) => minutes as u64 * 60 * 1_000,
    None => 0,
};

/// How long a node heard but not saved stays in the Peers list.
const HEARD_LISTED_S: u32 = 24 * 60 * 60;

/// What a peer invitation starts with.
const INVITATION: &str = "umsh:n:";

/// A node's link, and what its identity bundle says of it when the bundle
/// holds up.
pub(crate) struct NodeLink {
    pub key: PublicKey,
    pub bundle: Option<Bundle>,
}

/// An identity bundle that parses, and whose signature, if it has one, is
/// its key's.
pub(crate) struct Bundle {
    pub identity: NodeIdentityPayload,
    /// The bytes it came as, which a signed one is kept as.
    pub payload: alloc::vec::Vec<u8>,
    pub signed: bool,
}

/// Where a session with forward secrecy with a peer stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Session {
    Asked,
    Held,
}

/// When Discover nearby last asked, on the board's clock, and when it may
/// ask again.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Discovery {
    asked_at_ms: u64,
    ready_at_ms: u64,
}

/// How a node was last heard.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Link {
    /// Radio links the frame crossed, the last one into this device
    /// included.
    hop_count: Option<u8>,
    rssi_dbm: Option<i16>,
    snr_centibels: Option<i16>,
    /// When, on the board's clock.
    at_ms: u64,
}

impl Link {
    /// How many hops away the node is: one when heard directly.
    pub fn hops(&self) -> Option<u8> {
        self.hop_count
    }

    fn direct(&self) -> bool {
        self.hop_count == Some(1)
    }

    /// When it was heard, on the board's clock.
    pub(super) fn at_ms(&self) -> u64 {
        self.at_ms
    }

    /// How strongly it came in, when it came directly.
    pub(super) fn direct_signal(&self) -> Option<model::Signal> {
        let signal = model::Signal {
            rssi: self.rssi_dbm?,
            snr: self.snr_centibels?,
        };
        self.direct().then_some(signal)
    }

    /// Whether it still says where the node is.
    fn placed(&self) -> bool {
        self.hop_count.is_some() || self.rssi_dbm.is_some() || self.snr_centibels.is_some()
    }
}

impl<S: ChatStore> Chats<S> {
    // ─── Hearing ─────────────────────────────────────────────────────

    /// Notes how `key` was just heard.
    pub(super) fn hear(
        &mut self,
        key: &PublicKey,
        rx: &RxSummary,
        now_ms: u64,
        events: &mut dyn FnMut(NodeEvent),
    ) {
        let quiet = self
            .links
            .get(&key.0)
            .is_none_or(|link| now_ms.saturating_sub(link.at_ms) >= QUIET_MS);
        if !self.links.contains_key(&key.0)
            && self.links.len() >= LINKS_KEPT
            && let Some(oldest) = self
                .links
                .iter()
                .min_by_key(|(_, link)| link.at_ms)
                .map(|(key, _)| *key)
        {
            self.links.remove(&oldest);
        }
        self.links.insert(
            key.0,
            Link {
                hop_count: rx.hop_count,
                rssi_dbm: rx.rssi_dbm,
                snr_centibels: rx.snr_centibels,
                at_ms: now_ms,
            },
        );
        self.shown_changed(key, events);
        // Heard after a quiet spell, a placed node may now be recent enough
        // for the map. Otherwise the map reads how it was heard as it shows
        // it.
        if quiet && self.may_be_placed(key) {
            events(NodeEvent::PlacesChanged);
        }
        // What was heard can have taught the device node a route.
        if self.routed(key) {
            self.read_route(*key);
        }
    }

    /// Forgets where nodes not heard for [`LINK_FRESH_MS`] were heard
    /// from, keeping when.
    pub(super) fn lapse_links(&mut self, now_ms: u64, events: &mut dyn FnMut(NodeEvent)) {
        let lapsed: alloc::vec::Vec<[u8; 32]> = self
            .links
            .iter_mut()
            .filter(|(_, link)| link.placed() && now_ms.saturating_sub(link.at_ms) >= LINK_FRESH_MS)
            .map(|(key, link)| {
                link.hop_count = None;
                link.rssi_dbm = None;
                link.snr_centibels = None;
                *key
            })
            .collect();
        for key in lapsed {
            self.shown_changed(&PublicKey(key), events);
        }
    }

    /// What is shown of `key` changed: their row and page, when they are
    /// kept, and their chat.
    fn shown_changed(&self, key: &PublicKey, events: &mut dyn FnMut(NodeEvent)) {
        if let Ok(Some(kept)) = self.store.peer(key) {
            kept_changed(&kept, events);
        }
        if let Some(chat) = self.store.chat_for(&ConversationKey::Direct { peer: *key }) {
            events(NodeEvent::ChatChanged(chat.0));
        }
    }

    /// Takes a node's identity, as it claims it, from `payload`, a frame
    /// only its key could have sent or that its key signed. `update` is
    /// whether that frame may replace what is kept of the node.
    #[allow(clippy::too_many_arguments)]
    pub fn identify(
        &mut self,
        key: PublicKey,
        identity: &NodeIdentityPayload,
        payload: &[u8],
        update: IdentityUpdate,
        rx: &RxSummary,
        now_ms: u64,
        time: Option<u32>,
        events: &mut dyn FnMut(NodeEvent),
    ) {
        self.hear(&key, rx, now_ms, events);
        self.learn(key, identity, payload, true, update, time, events);
    }

    /// Keeps what `identity`, parsed from `payload`, says of the node
    /// `key`: its own word when `linked`, else someone else's, which never
    /// replaces its own. The node's own word, or a signed one, is kept
    /// whole: its name, location and the rest, and a signed one to pass
    /// on. Of anyone else's unsigned word only the node's role is kept.
    #[allow(clippy::too_many_arguments)]
    pub fn learn(
        &mut self,
        key: PublicKey,
        identity: &NodeIdentityPayload,
        payload: &[u8],
        linked: bool,
        update: IdentityUpdate,
        time: Option<u32>,
        events: &mut dyn FnMut(NodeEvent),
    ) {
        let before = self.store.peer(&key).ok().flatten();
        let kind = [identity.role.as_byte(), identity.capabilities.bits()];
        let kept = if (linked || identity.signature.is_some()) && payload.len() <= IDENTITY_MAX {
            payload
        } else {
            &kind[..]
        };
        let heard = PeerChange::Heard {
            at: time,
            name: identity.name.as_deref(),
            identity: Some(kept),
            linked,
            fill: update == IdentityUpdate::Fill,
        };
        if self.changed_peer(&key, heard, events).is_err() {
            return;
        }
        let after = self.store.peer(&key).ok().flatten();
        if let Some(after) = &after {
            kept_changed(after, events);
        }
        let renamed =
            before.as_ref().map(|before| &before.name) != after.as_ref().map(|after| &after.name);
        let moved =
            before.as_ref().and_then(advertised_at) != after.as_ref().and_then(advertised_at);
        // Newly known, or renamed, it may be a node a listing places.
        if moved || ((before.is_none() || renamed) && self.may_be_placed(&key)) {
            events(NodeEvent::PlacesChanged);
        }
        if before.is_none() || renamed {
            // Members known by their hints may be this node.
            events(NodeEvent::IdentitiesLearned);
            if let Some(chat) = self.store.chat_for(&ConversationKey::Direct { peer: key }) {
                events(NodeEvent::ChatChanged(chat.0));
            }
        }
    }

    /// How long ago `key` was heard, in seconds: on the board's clock when
    /// it was heard since the board started, else by the wall clock.
    pub(super) fn heard_ago(
        &self,
        key: &PublicKey,
        kept: Option<&PeerRecord>,
        now_ms: u64,
        wall: Option<u32>,
    ) -> Option<u32> {
        if let Some(link) = self.links.get(&key.0) {
            return Some(
                u32::try_from(now_ms.saturating_sub(link.at_ms) / 1_000).unwrap_or(u32::MAX),
            );
        }
        Some(wall?.saturating_sub(kept?.last_heard?))
    }

    /// The one known peer whose hint is `hint`, when only one is.
    pub(super) fn only_peer_with(&self, hint: NodeHint) -> Option<PublicKey> {
        let mut keys = self.store.peers_with_hint(hint);
        let key = keys.next()?;
        keys.next().is_none().then_some(key)
    }

    /// The known node a repeater's `hint` most plausibly names: the one it
    /// could be that forwards, else the one it could be at all. Two octets
    /// never prove which node it was.
    pub(super) fn name_repeater_hint(&self, hint: RepeaterHint) -> Option<PeerRecord> {
        let candidates: alloc::vec::Vec<PeerRecord> = self
            .store
            .peers_with_repeater_hint(hint)
            .filter_map(|key| self.store.peer(&key).ok().flatten())
            .collect();
        let mut forwarding = candidates.iter().filter(|kept| forwards(kept));
        if let (Some(only), None) = (forwarding.next(), forwarding.next()) {
            return Some(only.clone());
        }
        match candidates.as_slice() {
            [only] => Some(only.clone()),
            _ => None,
        }
    }

    /// How a repeater that forwarded under `hint` is shown: as the node it
    /// most plausibly is, else by the hint alone.
    pub fn repeater(&self, hint: RepeaterHint) -> Option<model::Repeater> {
        let (name, avatar, known) = match self.name_repeater_hint(hint) {
            Some(kept) => (
                name(&kept.key, Some(&kept)),
                avatar(&kept.key, Some(&kept)),
                Some(SharedText::new(self.heap, &address(&kept.key.0))?),
            ),
            None => {
                let mut text = String::<32>::new();
                _ = write!(text, "{hint}");
                let avatar = AvatarStyle::repeater_hint(&text);
                (text, avatar, None)
            }
        };
        Some(model::Repeater {
            name: SharedText::new(self.heap, &name)?,
            avatar,
            address: known,
            hint: hint.0,
        })
    }

    // ─── Saved peers ─────────────────────────────────────────────────

    /// The device keeps exactly `keys` as its peers, which the store's
    /// saved peers follow.
    pub fn hold_peers(&mut self, keys: &[[u8; 32]], events: &mut dyn FnMut(NodeEvent)) {
        if self.saved == keys {
            return;
        }
        self.saved.clear();
        self.saved.extend_from_slice(keys);
        for key in keys {
            let key = PublicKey(*key);
            if self
                .store
                .peer(&key)
                .ok()
                .flatten()
                .is_some_and(|kept| kept.saved)
            {
                continue;
            }
            let heard = self.store.peer(&key).ok().flatten().is_some();
            if let Ok(id) = self.changed_peer(&key, PeerChange::Save { name: None }, events) {
                events(NodeEvent::PeerChanged(id.0));
                if heard {
                    events(NodeEvent::HeardChanged);
                }
                self.saved_changed(&key, events);
            }
        }
        let gone: alloc::vec::Vec<PeerRecord> = self
            .store
            .peers(PeerFilter::Saved)
            .flatten()
            .filter(|kept| !keys.contains(&kept.key.0))
            .collect();
        for kept in gone {
            if self
                .changed_peer(&kept.key, PeerChange::Unsave, events)
                .is_ok()
            {
                events(NodeEvent::PeerRemoved(kept.id.0));
                events(NodeEvent::HeardChanged);
                self.saved_changed(&kept.key, events);
            }
        }
    }

    /// `key` was saved, or is saved no longer: the map shows which, where
    /// it places them.
    fn saved_changed(&self, key: &PublicKey, events: &mut dyn FnMut(NodeEvent)) {
        if self.may_be_placed(key) {
            events(NodeEvent::PlacesChanged);
        }
    }

    /// The peer `peer`, saved or heard, as a list shows them.
    pub fn peer(&self, peer: model::PeerId, now_ms: u64, wall: Option<u32>) -> Option<PeerSummary> {
        let kept = self.kept_peer(peer)?;
        let ago = self.heard_ago(&kept.key, Some(&kept), now_ms, wall);
        Some(self.peer_summary(&kept, ago, now_ms))
    }

    /// The saved peers, most recently heard first.
    pub fn peers(&self, now_ms: u64, wall: Option<u32>) -> alloc::vec::Vec<PeerSummary> {
        let mut saved: alloc::vec::Vec<(Option<u32>, PeerRecord)> = self
            .store
            .peers(PeerFilter::Saved)
            .flatten()
            .map(|kept| (self.heard_ago(&kept.key, Some(&kept), now_ms, wall), kept))
            .collect();
        saved.sort_by_key(|(ago, _)| ago.unwrap_or(u32::MAX));
        saved
            .iter()
            .map(|(ago, kept)| self.peer_summary(kept, *ago, now_ms))
            .collect()
    }

    /// The nodes heard but not saved in the past day, most recently heard
    /// first.
    pub fn heard_nodes(&self, now_ms: u64, wall: Option<u32>) -> alloc::vec::Vec<model::PeerId> {
        let mut heard: alloc::vec::Vec<(u32, model::PeerId)> = self
            .store
            .peers(PeerFilter::Heard)
            .flatten()
            .filter_map(|kept| {
                let ago = self.heard_ago(&kept.key, Some(&kept), now_ms, wall)?;
                (ago <= HEARD_LISTED_S).then_some((ago, kept.id.0))
            })
            .collect();
        heard.sort_by_key(|(ago, _)| *ago);
        heard.into_iter().map(|(_, peer)| peer).collect()
    }

    fn peer_summary(&self, kept: &PeerRecord, ago: Option<u32>, now_ms: u64) -> PeerSummary {
        let link = self.links.get(&kept.key.0);
        let answered = self.discovery.is_some_and(|asked| {
            now_ms < asked.ready_at_ms && link.is_some_and(|link| link.at_ms > asked.asked_at_ms)
        });
        PeerSummary {
            id: kept.id.0,
            avatar: avatar(&kept.key, Some(kept)),
            name: name(&kept.key, Some(kept)),
            hops: link.and_then(Link::hops),
            signal: link
                .filter(|link| link.direct())
                .and_then(|link| link.snr_centibels)
                .map(bars),
            heard: ago.map(short_age).unwrap_or_default(),
            saved: kept.saved,
            answered,
        }
    }

    /// The peer `peer` this device keeps a record of, saved or heard.
    pub(super) fn kept_peer(&self, peer: model::PeerId) -> Option<PeerRecord> {
        self.store
            .peers(PeerFilter::All)
            .flatten()
            .find(|kept| kept.id == PeerId(peer))
    }

    /// The saved peer `peer`.
    pub(super) fn saved_peer(&self, peer: model::PeerId) -> Option<PeerRecord> {
        self.kept_peer(peer).filter(|kept| kept.saved)
    }

    /// Writes `change` to what is kept of `key`, and tells the interface of
    /// the heard peers the store let go of to make room.
    fn changed_peer(
        &mut self,
        key: &PublicKey,
        change: PeerChange<'_>,
        events: &mut dyn FnMut(NodeEvent),
    ) -> Result<PeerId, StoreError> {
        let id = self.store.update_peer(key, change)?;
        let evicted = self.store.evicted_peers();
        for gone in evicted {
            events(NodeEvent::PeerRemoved(gone.0));
        }
        if !evicted.is_empty() {
            events(NodeEvent::HeardChanged);
        }
        Ok(id)
    }

    /// The peer at `address`, kept from now on as heard when nothing was
    /// kept of them: a page shows only a kept peer. `None` for this
    /// device's own address.
    pub fn keep_peer_at(
        &mut self,
        address: &str,
        events: &mut dyn FnMut(NodeEvent),
    ) -> Option<model::PeerId> {
        let key = PublicKey(base58::decode(address.trim().as_bytes()).ok()?);
        if self.facade.as_ref().map(|facade| facade.local_key()) == Some(key) {
            return None;
        }
        // Read, never written: hearing again would move them up among the
        // nodes heard.
        if let Some(kept) = self.store.peer(&key).ok().flatten() {
            return Some(kept.id.0);
        }
        let heard = PeerChange::Heard {
            at: None,
            name: None,
            identity: None,
            linked: false,
            fill: true,
        };
        let id = self.changed_peer(&key, heard, events).ok()?;
        events(NodeEvent::HeardChanged);
        Some(id.0)
    }

    pub fn peer_detail(
        &self,
        peer: model::PeerId,
        now_ms: u64,
        wall: Option<u32>,
    ) -> Option<PeerDetail> {
        let kept = self.kept_peer(peer)?;
        Some(PeerDetail {
            address: address(&kept.key.0),
            route: self
                .peer_route(peer, now_ms)
                .map(|route| model::route_text(&route)),
            heard: self
                .heard_ago(&kept.key, Some(&kept), now_ms, wall)
                .map(long_age)
                .unwrap_or_default(),
            forward_secrecy: kept.forward_secrecy,
            // Forward secrecy is a saved peer's.
            secrecy: kept.saved.then(|| self.secrecy_status(&kept.key)).flatten(),
            saved: kept.saved,
            forwards: forwards(&kept),
            alias: kept.alias.as_deref().map(cut),
            advertised: kept.name.as_deref().map(cut),
        })
    }

    /// Keeps `member` among the saved peers, called by the name they gave
    /// when nothing else names them. Returns their key, for the device to
    /// keep too, and how the Peers list shows them.
    pub fn save_peer(
        &mut self,
        member: &Member,
        now_ms: u64,
        wall: Option<u32>,
        events: &mut dyn FnMut(NodeEvent),
    ) -> Option<(PublicKey, PeerSummary)> {
        let key = PublicKey(base58::decode(member.address.as_ref()?.as_bytes()).ok()?);
        let kept = self.store.peer(&key).ok().flatten();
        let lettering = address(&key.0);
        let given = member.sender.name.as_str();
        let name = (kept.as_ref().is_none_or(|kept| kept.name.is_none())
            && given != unnamed_member(lettering.get(..4).unwrap_or_default()).as_str())
        .then_some(given);
        self.save_key(key, name, now_ms, wall, events)
    }

    /// Keeps the heard peer `peer` among the saved peers. Returns their
    /// key, for the device to keep too, and how the Peers list shows them.
    pub fn save_kept(
        &mut self,
        peer: model::PeerId,
        now_ms: u64,
        wall: Option<u32>,
        events: &mut dyn FnMut(NodeEvent),
    ) -> Option<(PublicKey, PeerSummary)> {
        let kept = self.kept_peer(peer)?;
        self.save_key(kept.key, None, now_ms, wall, events)
    }

    /// Keeps `key` among the saved peers, called `name` when nothing else
    /// names them.
    fn save_key(
        &mut self,
        key: PublicKey,
        name: Option<&str>,
        now_ms: u64,
        wall: Option<u32>,
        events: &mut dyn FnMut(NodeEvent),
    ) -> Option<(PublicKey, PeerSummary)> {
        let heard = self
            .store
            .peer(&key)
            .ok()
            .flatten()
            .is_some_and(|kept| !kept.saved);
        let id = self
            .changed_peer(&key, PeerChange::Save { name }, events)
            .ok()?;
        if !self.saved.contains(&key.0) {
            self.saved.push(key.0);
        }
        events(NodeEvent::PeerChanged(id.0));
        // It leaves the nodes heard.
        if heard {
            events(NodeEvent::HeardChanged);
        }
        // Saving takes up their chat, a request until now.
        if let Some(chat) = self.store.chat_for(&ConversationKey::Direct { peer: key }) {
            events(NodeEvent::ChatChanged(chat.0));
        }
        self.saved_changed(&key, events);
        let kept = self.store.peer(&key).ok().flatten()?;
        let ago = self.heard_ago(&key, Some(&kept), now_ms, wall);
        Some((key, self.peer_summary(&kept, ago, now_ms)))
    }

    /// No longer keeps the saved peer `peer`. Returns their key, for the
    /// device to let go of too.
    pub fn forget_peer(
        &mut self,
        peer: model::PeerId,
        events: &mut dyn FnMut(NodeEvent),
    ) -> Option<PublicKey> {
        let kept = self.saved_peer(peer)?;
        self.changed_peer(&kept.key, PeerChange::Unsave, events)
            .ok()?;
        self.saved.retain(|key| *key != kept.key.0);
        self.forget_way(&kept.key, events);
        events(NodeEvent::PeerRemoved(peer));
        // It is among the nodes heard again.
        events(NodeEvent::HeardChanged);
        self.saved_changed(&kept.key, events);
        Some(kept.key)
    }

    /// The kept peer, saved or heard, at the other end of the direct
    /// chat `chat`.
    pub fn chat_peer(&self, chat: model::ChatId) -> Option<model::PeerId> {
        let ConversationKey::Direct { peer } = self.conversation(chat)? else {
            return None;
        };
        let kept = self.store.peer(&peer).ok().flatten()?;
        Some(kept.id.0)
    }

    /// Keeps whether `peer` prefers forward secrecy. Turned off, any
    /// session with them ends, and what waits on one fails rather than ask
    /// for another: the user can send it again, with or without.
    pub fn set_forward_secrecy(
        &mut self,
        peer: model::PeerId,
        on: bool,
        now_ms: u64,
        time: Option<u32>,
        events: &mut dyn FnMut(NodeEvent),
    ) {
        let Some(kept) = self.saved_peer(peer) else {
            return;
        };
        if self
            .changed_peer(&kept.key, PeerChange::ForwardSecrecy(on), events)
            .is_ok()
        {
            events(NodeEvent::PeerChanged(peer));
        }
        // A session is asked for only when something is said that needs
        // one.
        if !on {
            if let Some(was) = self.secrecy.remove(&kept.key.0) {
                if was == Session::Held {
                    self.note_secrecy_last(&kept.key, SecrecyOutcome::EndedHere);
                }
                self.commands.push_back(Command::EndSecrecy {
                    peer: kept.key,
                    options: secrecy_options(),
                });
            }
            if let Some(facade) = &mut self.facade {
                self.outbox.fail_secrecy_waits(&kept.key, facade, now_ms);
            }
            self.settle(None, now_ms, time, events);
        }
        self.shown_changed(&kept.key, events);
    }

    /// Calls the kept peer `peer` `alias` here, or by its own name again
    /// when `None`.
    pub fn set_peer_alias(
        &mut self,
        peer: model::PeerId,
        alias: Option<&str>,
        events: &mut dyn FnMut(NodeEvent),
    ) {
        let Some(kept) = self.kept_peer(peer) else {
            return;
        };
        if self
            .changed_peer(&kept.key, PeerChange::Alias(alias), events)
            .is_err()
        {
            return;
        }
        kept_changed(&kept, events);
        // Its chat and the members it may be are shown by it, and so is
        // its pin.
        events(NodeEvent::IdentitiesLearned);
        if self.may_be_placed(&kept.key) {
            events(NodeEvent::PlacesChanged);
        }
        if let Some(chat) = self
            .store
            .chat_for(&ConversationKey::Direct { peer: kept.key })
        {
            events(NodeEvent::ChatChanged(chat.0));
        }
    }

    /// Whether what is sent in `conversation` now goes under a session
    /// with forward secrecy: one is held, or the peer prefers one and what
    /// is sent waits for it.
    pub fn sends_secret(&self, conversation: &ConversationKey) -> bool {
        match conversation {
            ConversationKey::Direct { peer } => {
                self.secrecy.get(&peer.0) == Some(&Session::Held) || self.prefers_secrecy(peer)
            }
            _ => false,
        }
    }

    /// Whether `peer` is a saved peer who prefers forward secrecy.
    fn prefers_secrecy(&self, peer: &PublicKey) -> bool {
        self.store
            .peer(peer)
            .ok()
            .flatten()
            .is_some_and(|kept| kept.saved && kept.forward_secrecy)
    }

    /// Asks `peer` for a session with forward secrecy when none is asked for
    /// or held.
    fn ask_secrecy(&mut self, peer: PublicKey) {
        if let alloc::collections::btree_map::Entry::Vacant(entry) = self.secrecy.entry(peer.0) {
            entry.insert(Session::Asked);
            self.commands.push_back(Command::StartSecrecy {
                peer,
                options: secrecy_options().with_ack_requested(true),
            });
        }
    }

    /// Takes `ticket` as the request for a session with forward secrecy
    /// just sent to `peer`: what waits on that session shows how it goes.
    pub fn secrecy_asked(&mut self, peer: PublicKey, ticket: umsh_node::SendProgressTicket) {
        self.outbox.secrecy_asked(&peer, ticket);
    }

    /// Takes word of a session with forward secrecy with `peer`. One that
    /// ended or could not be had is asked for again only when something
    /// waits on it; what waited on one that could not be had fails.
    ///
    /// Only this device's own request fails: a failure while a session is
    /// held, or with nothing asked, leaves things as they are. A retired
    /// session ending changes no session here.
    pub fn secrecy(
        &mut self,
        peer: PublicKey,
        change: Secrecy,
        now_ms: u64,
        time: Option<u32>,
        events: &mut dyn FnMut(NodeEvent),
    ) {
        let asked = self.secrecy.get(&peer.0) == Some(&Session::Asked);
        let was = match change {
            Secrecy::Established => self.secrecy.insert(peer.0, Session::Held),
            Secrecy::Ended(PfsEndReason::Retired) => self.secrecy.get(&peer.0).copied(),
            Secrecy::Ended(why) => {
                let was = self.secrecy.remove(&peer.0);
                if was.is_some() {
                    self.note_secrecy_last(&peer, ended(why));
                }
                was
            }
            Secrecy::Failed(why) if asked => {
                self.note_secrecy_last(&peer, failed(why));
                self.secrecy.remove(&peer.0)
            }
            Secrecy::Failed(_) => self.secrecy.get(&peer.0).copied(),
        };
        let held = self.secrecy.get(&peer.0) == Some(&Session::Held);
        if held != (was == Some(Session::Held)) || was != self.secrecy.get(&peer.0).copied() {
            self.shown_changed(&peer, events);
        }
        if matches!(change, Secrecy::Failed(_))
            && asked
            && let Some(facade) = &mut self.facade
        {
            self.outbox.fail_secrecy_waits(&peer, facade, now_ms);
        }
        self.reread_secrecy(&peer);
        self.settle_secrecy_waits();
        self.settle(None, now_ms, time, events);
    }

    /// Asks the saved peer `peer` for a session with forward secrecy now,
    /// whatever Automatic PFS says, unless one is asked for or held.
    pub fn start_secrecy(&mut self, peer: model::PeerId, events: &mut dyn FnMut(NodeEvent)) {
        let Some(kept) = self.saved_peer(peer) else {
            return;
        };
        if !self.secrecy.contains_key(&kept.key.0) {
            self.ask_secrecy(kept.key);
            self.shown_changed(&kept.key, events);
            self.reread_secrecy(&kept.key);
        }
    }

    /// Ends the session with forward secrecy with the saved peer `peer`,
    /// or the request for one, leaving Automatic PFS as it is. What waits
    /// on it fails, for the user to send again.
    pub fn end_secrecy(
        &mut self,
        peer: model::PeerId,
        now_ms: u64,
        time: Option<u32>,
        events: &mut dyn FnMut(NodeEvent),
    ) {
        let Some(kept) = self.saved_peer(peer) else {
            return;
        };
        let key = kept.key;
        let read = self
            .secrecy_read
            .filter(|(read, ..)| *read == key.0)
            .map(|(_, read, _)| read);
        let was = self.secrecy.remove(&key.0);
        // A session the peer asked for and the device answered is the
        // device node's alone until the peer confirms it.
        let answered = read.is_some_and(|read| read.starting && !read.requested_here);
        let active = was == Some(Session::Held) || read.is_some_and(|r| r.active_ms.is_some());
        if was.is_none() && !answered && !active {
            return;
        }
        if active {
            self.note_secrecy_last(&key, SecrecyOutcome::EndedHere);
        }
        // Nothing is live once ended, whatever the reread finds retired.
        if let Some((_, read, _)) = self
            .secrecy_read
            .as_mut()
            .filter(|(read, ..)| *read == key.0)
        {
            read.starting = false;
            read.active_ms = None;
            read.requested_here = false;
        }
        self.commands.push_back(Command::EndSecrecy {
            peer: key,
            options: secrecy_options(),
        });
        if let Some(facade) = &mut self.facade {
            self.outbox.fail_secrecy_waits(&key, facade, now_ms);
        }
        self.shown_changed(&key, events);
        self.reread_secrecy(&key);
        self.settle(None, now_ms, time, events);
    }

    /// Asks the device node for its session with forward secrecy with the
    /// saved peer `peer`.
    pub fn load_secrecy(&mut self, peer: model::PeerId) {
        if let Some(kept) = self.saved_peer(peer) {
            self.secrecy_read = None;
            self.commands
                .push_back(Command::ReadSecrecy { peer: kept.key });
        }
    }

    /// Reads the session with forward secrecy with `peer` again, if it is
    /// the one a page shows.
    fn reread_secrecy(&mut self, peer: &PublicKey) {
        if self.secrecy_read.is_some_and(|(read, ..)| read == peer.0) {
            self.commands
                .push_back(Command::ReadSecrecy { peer: *peer });
        }
    }

    /// Takes the session with forward secrecy with `peer` as the device
    /// node holds it, read at `now_ms`.
    pub fn secrecy_read(
        &mut self,
        peer: PublicKey,
        read: SecrecyRead,
        now_ms: u64,
        events: &mut dyn FnMut(NodeEvent),
    ) {
        self.secrecy_read = Some((peer.0, read, now_ms));
        self.shown_changed(&peer, events);
    }

    /// The session with forward secrecy with the saved peer `peer`, as last
    /// read, at `now_ms`.
    pub fn secrecy_view(&self, peer: model::PeerId, now_ms: u64) -> Option<SecrecyView> {
        let kept = self.saved_peer(peer)?;
        let key = kept.key;
        let (read, at) = self
            .secrecy_read
            .filter(|(read, ..)| *read == key.0)
            .map(|(_, read, at)| (read, at))?;
        let since = now_ms.saturating_sub(at);
        let left = |ms: u64| ms.checked_sub(since).filter(|ms| *ms > 0);
        let status = self.secrecy_status(&key).unwrap_or_default();
        let ends_in = read.active_ms.and_then(left).map(duration);
        Some(SecrecyView {
            status,
            ends_in: (status == SecrecyStatus::Active)
                .then_some(ends_in)
                .flatten(),
            started_here: read.requested_here,
            last: self.secrecy_last.get(&key.0).copied(),
            retired: read.retired.and_then(|ms| {
                Some(RetiredSecrecy {
                    ends_in: duration(left(ms)?),
                })
            }),
        })
    }

    /// Where the session with forward secrecy with `key` stands; `None`
    /// where this device cannot hold one.
    fn secrecy_status(&self, key: &PublicKey) -> Option<SecrecyStatus> {
        if !cfg!(feature = "software-crypto") {
            return None;
        }
        Some(match self.secrecy.get(&key.0) {
            Some(Session::Asked) => SecrecyStatus::Starting,
            Some(Session::Held) => SecrecyStatus::Active,
            // One the peer asked for, answered and waiting for the peer.
            None if self
                .secrecy_read
                .is_some_and(|(read, r, _)| read == key.0 && r.starting && !r.requested_here) =>
            {
                SecrecyStatus::Starting
            }
            None => SecrecyStatus::None,
        })
    }

    /// Remembers how the last session with `peer`, or attempt at one,
    /// ended.
    fn note_secrecy_last(&mut self, peer: &PublicKey, last: SecrecyOutcome) {
        if self.secrecy_last.len() >= SECRECY_LAST && !self.secrecy_last.contains_key(&peer.0) {
            self.secrecy_last.pop_first();
        }
        self.secrecy_last.insert(peer.0, last);
    }

    /// Settles the frames waiting on a session with forward secrecy: those
    /// to a peer one is held with go next, and the rest wait on one asked
    /// for until it is held or cannot be had. Each was sent under forward
    /// secrecy as the composer showed it, so it asks for one whatever the
    /// peer prefers: a session that ended under it, or before it went, is
    /// no reason for it to go without.
    pub(super) fn settle_secrecy_waits(&mut self) {
        for peer in self.outbox.awaiting_secrecy() {
            let peer = PublicKey(peer);
            if self.secrecy.get(&peer.0) == Some(&Session::Held) {
                self.outbox.release_secrecy_waits(&peer);
            } else {
                self.ask_secrecy(peer);
            }
        }
    }

    /// Asks the device node to ping `peer`.
    pub fn ping(&mut self, peer: model::PeerId, now_ms: u64) {
        let Some(kept) = self.kept_peer(peer) else {
            return;
        };
        self.pinged(kept.key, now_ms);
        // By full key, in case the peer has not registered us.
        let options = with_flood_reach(SendOptions::default(), FLOOD_HOPS)
            .with_full_source()
            .with_trace()
            .with_mic_size(PING_MIC_SIZE);
        // Asking how it went out, which a peer answers with a Route Report.
        self.commands.push_back(Command::Ping {
            peer: kept.key,
            options,
            report: true,
        });
    }

    /// Asks the device node to ping `peer` along `hints`, flooding
    /// `flood_hops` past the last of them, without holding that route.
    pub fn ping_along(
        &mut self,
        peer: model::PeerId,
        hints: &[[u8; 2]],
        flood_hops: u8,
        now_ms: u64,
    ) {
        let Some(kept) = self.kept_peer(peer) else {
            return;
        };
        let route: Vec<RepeaterHint, { model::MAX_PATH }> =
            hints.iter().copied().map(RepeaterHint).collect();
        // Given even when empty: no route at all would let the MAC send by
        // the route it holds, and an empty one is direct.
        let Ok(options) = SendOptions::default()
            .with_full_source()
            .with_mic_size(PING_MIC_SIZE)
            .try_with_source_route(&route)
        else {
            return;
        };
        self.pinged(kept.key, now_ms);
        // Last: a source route back-fills a flood budget, and a path that
        // does not work should say so rather than flood further than asked.
        let options = options.with_trace().with_route_slack(flood_hops);
        // Not asking how it went out: a report would teach the route it
        // only tests.
        self.commands.push_back(Command::Ping {
            peer: kept.key,
            options,
            report: false,
        });
    }

    /// Asks the kept peer `peer` for their identity, which arrives as any
    /// identity does.
    pub fn request_peer_identity(&mut self, peer: model::PeerId) {
        let Some(kept) = self.kept_peer(peer) else {
            return;
        };
        // The node names us by full key itself.
        let options = with_flood_reach(SendOptions::default(), FLOOD_HOPS);
        self.commands.push_back(Command::AskPeer {
            peer: kept.key,
            options,
        });
    }

    /// What the chats ask of the device node next.
    pub fn command(&mut self) -> Option<Command> {
        self.commands.pop_front()
    }

    // ─── Finding peers ───────────────────────────────────────────────

    /// The direct chat with the node at `address_text`, if there is one.
    pub fn find_direct_chat(
        &self,
        address_text: &str,
    ) -> Option<umsh_ux_communicator::model::ChatId> {
        let key = PublicKey(base58::decode(address_text.as_bytes()).ok()?);
        let chat = self
            .store
            .chat_for(&ConversationKey::Direct { peer: key })?;
        Some(chat.0)
    }

    /// The direct chat with the node at `address`, made if there is none.
    /// A new chat is called `name` when nothing else names the node.
    pub fn direct_chat(
        &mut self,
        address_text: &str,
        name_given: &str,
        events: &mut dyn FnMut(NodeEvent),
    ) -> Option<ChatSummary> {
        let key = PublicKey(base58::decode(address_text.as_bytes()).ok()?);
        let conversation = ConversationKey::Direct { peer: key };
        let chat = match self.store.chat_for(&conversation) {
            // Opened from here, a request is taken up.
            Some(chat) => {
                if self.store.chat(chat).is_some_and(|kept| kept.request()) {
                    self.accept_chat(chat.0, events);
                }
                chat
            }
            None => {
                let unnamed = self
                    .store
                    .peer(&key)
                    .ok()
                    .flatten()
                    .is_none_or(|kept| kept.shown_name().is_none());
                let lettering = address(&key.0);
                let name = (unnamed
                    && !name_given.trim().is_empty()
                    && name_given != lettering.get(..4).unwrap_or_default())
                .then_some(name_given);
                let open = ChatChange::Open { conversation, name };
                let chat = self.store.update_chat(ChatId(0), open).ok()?;
                self.announce_evicted(events);
                events(NodeEvent::ChatChanged(chat.0));
                chat
            }
        };
        self.chat(chat.0)
    }

    /// What `text`, typed as an address or a peer invitation, names so far.
    pub fn inspect_peer(&self, text: &str) -> PeerEntry {
        let text = text.trim();
        if text.is_empty() {
            return PeerEntry::Empty;
        }
        let (digits, identity) =
            match umsh_uri::strip_scheme(text).and_then(|rest| rest.strip_prefix("n:")) {
                Some(rest) => match rest.split_once(':') {
                    Some((digits, identity)) => (digits, Some(identity)),
                    None => (rest, None),
                },
                // An invitation still being typed.
                None if INVITATION.starts_with(text) => ("", None),
                None => (text, None),
            };
        if digits.is_empty() {
            return PeerEntry::Partial {
                avatar: None,
                hint: String::new(),
                missing: base58::ENCODED_LEN as u8,
            };
        }
        if digits.len() == base58::ENCODED_LEN {
            let Ok(key) = base58::decode(digits.as_bytes()) else {
                return PeerEntry::Invalid;
            };
            let key = PublicKey(key);
            let kept = self.store.peer(&key).ok().flatten();
            // A known node's name here; else the one its invitation gives.
            let named = kept.as_ref().and_then(PeerRecord::shown_name).map(cut);
            let invited = identity
                .and_then(|identity| self.bundle(&key, identity))
                .and_then(|bundle| bundle.identity.name)
                .map(|name| cut(&name));
            return PeerEntry::Complete {
                avatar: avatar(&key, kept.as_ref()),
                hint: cut(&digits[..4]),
                address: cut(digits),
                name: named.or(invited),
            };
        }
        let Ok((low, high)) = base58::prefix_bounds(digits.as_bytes()) else {
            return PeerEntry::Invalid;
        };
        // The avatar shows once the characters settle the hint.
        let settled = low[..3] == high[..3];
        let mut hint: String<8> = String::new();
        if settled {
            _ = write!(hint, "{}", NodeHint([low[0], low[1], low[2]]));
        }
        PeerEntry::Partial {
            avatar: settled
                .then(|| AvatarStyle::peer([low[0], low[1], low[2]], &hint, PeerShape::Hexagon)),
            hint,
            missing: (base58::ENCODED_LEN - digits.len()) as u8,
        }
    }

    /// The node `text` links to, when the whole of it is a node's link.
    pub(super) fn node_link(&self, text: &str) -> Option<NodeLink> {
        let Ok(UmshUri::Node(node)) = umsh_uri::parse_umsh_str(text.trim()) else {
            return None;
        };
        let key = node.public_key;
        Some(NodeLink {
            key,
            bundle: node.identity_data.and_then(|data| self.bundle(&key, data)),
        })
    }

    /// What a message whose whole text is `body` offers as a card: the
    /// group it invites to, or the node it introduces.
    pub(super) fn card_in(&self, body: &str) -> Option<Card> {
        if let Some(invite) = self.invite_in(body) {
            return Some(Card::Group(invite));
        }
        let link = self.node_link(body)?;
        let kept = self.store.peer(&link.key).ok().flatten();
        // Called as it is kept here; else as its link calls it.
        let named = kept.as_ref().and_then(PeerRecord::shown_name);
        let given = link.bundle.and_then(|bundle| bundle.identity.name);
        let name = match named.or(given.as_deref()) {
            Some(name) => SharedText::new(self.heap, name)?,
            None => SharedText::new(self.heap, &name(&link.key, None))?,
        };
        Some(Card::Contact(Contact {
            key: link.key.0,
            name,
            avatar: avatar(&link.key, kept.as_ref()),
        }))
    }

    /// The identity bundle `data` carries for `key`, when it parses and
    /// any signature it has is `key`'s.
    fn bundle(&self, key: &PublicKey, data: &str) -> Option<Bundle> {
        let payload = umsh_uri::decode_base58_bytes(data).ok()?;
        let identity = NodeIdentityPayload::from_bytes(&payload).ok()?;
        let signed = match &identity.signature {
            None => false,
            Some(signature) => {
                let covered = &payload[..payload.len() - signature.len()];
                if !(self.crypto.verify)(key, covered, signature) {
                    return None;
                }
                true
            }
        };
        Some(Bundle {
            identity,
            payload,
            signed,
        })
    }

    /// What is known of the node `text` names, a node's link or its bare
    /// address. A link's identity is kept as heard, as its key's own word
    /// only when its key signed it.
    pub fn known_member(
        &mut self,
        text: &str,
        now_ms: u64,
        wall: Option<u32>,
        events: &mut dyn FnMut(NodeEvent),
    ) -> Option<Member> {
        let text = text.trim();
        let key = match self.node_link(text) {
            Some(link) => {
                let me = self.facade.as_ref().map(|facade| facade.local_key());
                if let Some(bundle) = &link.bundle
                    && me != Some(link.key)
                {
                    self.learn(
                        link.key,
                        &bundle.identity,
                        &bundle.payload,
                        bundle.signed,
                        IdentityUpdate::Replace,
                        None,
                        events,
                    );
                }
                link.key
            }
            None => PublicKey(base58::decode(text.as_bytes()).ok()?),
        };
        Some(self.member_of(&key, now_ms, wall))
    }

    /// Takes the contact a contact exchange brought, `signed` when its
    /// node identity is signed by `key`. It is kept as heard, never saved.
    #[cfg(feature = "software-crypto")]
    #[allow(clippy::too_many_arguments)]
    pub fn exchanged(
        &mut self,
        key: PublicKey,
        identity: &NodeIdentityPayload,
        payload: &[u8],
        signed: bool,
        now_ms: u64,
        wall: Option<u32>,
        events: &mut dyn FnMut(NodeEvent),
    ) -> Member {
        self.learn(
            key,
            identity,
            payload,
            signed,
            IdentityUpdate::Replace,
            wall,
            events,
        );
        self.member_of(&key, now_ms, wall)
    }

    /// What is known of the node `key`, under the name it is kept by.
    pub(super) fn member_of(&self, key: &PublicKey, now_ms: u64, wall: Option<u32>) -> Member {
        let kept = self.store.peer(key).ok().flatten();
        let mut hint = String::new();
        _ = write!(hint, "{}", key.hint());
        Member {
            sender: Sender {
                name: cut(&name(key, kept.as_ref())),
                avatar: avatar(key, kept.as_ref()),
            },
            hint,
            address: Some(address(&key.0)),
            heard: self
                .heard_ago(key, kept.as_ref(), now_ms, wall)
                .map(short_age)
                .unwrap_or_default(),
            saved: kept.as_ref().is_some_and(|kept| kept.saved),
            forwards: kept.as_ref().is_some_and(forwards),
        }
    }

    /// The key of the kept peer `peer`, and whether they are saved.
    pub fn peer_key(&self, peer: model::PeerId) -> Option<(PublicKey, bool)> {
        self.kept_peer(peer).map(|kept| (kept.key, kept.saved))
    }

    /// The key `member` is at, and whether they are a saved peer.
    pub fn member_key(&self, member: &Member) -> Option<(PublicKey, bool)> {
        let key = PublicKey(base58::decode(member.address.as_ref()?.as_bytes()).ok()?);
        let saved = self
            .store
            .peer(&key)
            .ok()
            .flatten()
            .is_some_and(|kept| kept.saved);
        Some((key, saved))
    }

    /// The saved peer at `address`.
    pub fn saved_at(&self, address: &str) -> Option<model::PeerId> {
        let key = PublicKey(base58::decode(address.as_bytes()).ok()?);
        let kept = self.store.peer(&key).ok().flatten()?;
        kept.saved.then_some(kept.id.0)
    }

    /// The link that shares the kept peer `peer`: their address, and
    /// what is known of them as [`shared_identity`] gives it.
    pub fn contact_uri(&self, peer: model::PeerId) -> Option<ContactUri> {
        let kept = self.kept_peer(peer)?;
        let mut uri = ContactUri::new();
        uri.push_str(INVITATION).ok()?;
        uri.push_str(&address(&kept.key.0)).ok()?;
        if let Some(identity) = shared_identity(&kept) {
            let mut whole = uri.clone();
            let carried = whole.push(':').is_ok()
                && whole
                    .push_str(&umsh_uri::encode_base58_bytes(&identity))
                    .is_ok();
            if carried {
                uri = whole;
            }
        }
        Some(uri)
    }

    /// Nodes heard but not saved whose names have a word starting with
    /// `query`, most recently heard first.
    pub fn find_heard(&self, query: &str, now_ms: u64, wall: Option<u32>) -> Vec<Heard, MAX_HEARD> {
        let mut found = Vec::new();
        for kept in self.store.peers(PeerFilter::Heard).flatten() {
            let Some(name) = kept.shown_name() else {
                continue;
            };
            if word_match(name, query).is_none() {
                continue;
            }
            let link = self.links.get(&kept.key.0);
            let heard = Heard {
                address: address(&kept.key.0),
                avatar: avatar(&kept.key, Some(&kept)),
                name: cut(name),
                distance: distance(link.and_then(Link::hops)),
                age: self
                    .heard_ago(&kept.key, Some(&kept), now_ms, wall)
                    .map(short_age)
                    .unwrap_or_default(),
            };
            if found.push(heard).is_err() {
                break;
            }
        }
        found
    }

    /// Asks the nodes in direct range that `filter` admits who they are,
    /// unless the last ask is still waiting out its turn. Whether it asked.
    pub fn discover(
        &mut self,
        filter: model::DiscoverFilter,
        now_ms: u64,
        events: &mut dyn FnMut(NodeEvent),
    ) -> bool {
        if self.discovery_wait(now_ms).is_some() {
            return false;
        }
        let ready_at_ms = now_ms + umsh_node::DISCOVERY_COOLDOWN_MS;
        self.discovery = Some(Discovery {
            asked_at_ms: now_ms,
            ready_at_ms,
        });
        self.commands.push_back(Command::Discover {
            filter,
            ready_at_ms,
        });
        // Rows that answered the last ask no longer stand out.
        events(NodeEvent::HeardChanged);
        true
    }

    /// Seconds until Discover nearby may ask again, rounded up; `None`
    /// once it may.
    pub fn discovery_wait(&self, now_ms: u64) -> Option<u16> {
        let left = self.discovery?.ready_at_ms.checked_sub(now_ms)?;
        (left > 0).then(|| u16::try_from(left.div_ceil(1_000)).unwrap_or(u16::MAX))
    }

    /// The ask whose wait ends at `ready_at_ms` could not be sent, so it
    /// gives the wait back, unless another has asked since.
    pub fn undiscovered(&mut self, ready_at_ms: u64, events: &mut dyn FnMut(NodeEvent)) {
        if self
            .discovery
            .is_some_and(|asked| asked.ready_at_ms == ready_at_ms)
        {
            self.discovery = None;
            events(NodeEvent::HeardChanged);
        }
    }

    /// Asks the repeater that forwards under `hint` who it is, by way of
    /// the repeaters `before` it: with none, only the nodes in earshot, as
    /// one heard carrying our own frame is.
    pub fn identify_repeater(&mut self, hint: RepeaterHint, before: &[RepeaterHint]) {
        self.commands.push_back(Command::AskRepeater {
            hint,
            route: before.to_vec(),
        });
    }

    /// Asks the group `message` came on for the identity of the member
    /// who sent it.
    pub fn request_identity(&mut self, chat: model::ChatId, message: model::MessageId) {
        let Some(ConversationKey::GroupChat { group }) = self.conversation(chat) else {
            return;
        };
        let Ok(Some(record)) = self.store.message(MessageId(message)) else {
            return;
        };
        let SenderScope::ClaimedMember(hint) = record.sender else {
            return;
        };
        let Some(facade) = &self.facade else {
            return;
        };
        let groups = facade.groups();
        let Some(key) = groups.key(&group) else {
            return;
        };
        let reach = group_reach(groups, &self.policy.well_known, &group, FLOOD_HOPS);
        // The node names us by full key itself, so the member can answer.
        let options = with_flood_reach(SendOptions::default(), reach);
        self.commands.push_back(Command::AskGroup {
            group: key,
            hint,
            options,
        });
    }
}

/// How a node is drawn: its hint's color, its address's first characters,
/// and the shape of what it says it is.
pub(super) fn avatar(key: &PublicKey, kept: Option<&PeerRecord>) -> AvatarStyle {
    let lettering = address(&key.0);
    AvatarStyle::peer(
        key.hint().0,
        lettering.get(..4).unwrap_or_default(),
        shape(kept),
    )
}

/// What a node is called: its alias or its name, else its address's
/// first characters.
pub(super) fn name(key: &PublicKey, kept: Option<&PeerRecord>) -> String<32> {
    match kept.and_then(PeerRecord::shown_name) {
        Some(name) => cut(name),
        None => cut(address(&key.0).get(..4).unwrap_or_default()),
    }
}

/// What is shown of the kept peer `kept` changed: a saved peer's row
/// and page, or what is shown of the nodes heard.
fn kept_changed(kept: &PeerRecord, events: &mut dyn FnMut(NodeEvent)) {
    if kept.saved {
        events(NodeEvent::PeerChanged(kept.id.0));
    } else {
        events(NodeEvent::HeardChanged);
    }
}

/// Whether a node forwards others' traffic, by the identity it is kept
/// with.
pub(super) fn forwards(kept: &PeerRecord) -> bool {
    let Some(&[role, capabilities]) = kept.identity.get(..2) else {
        return false;
    };
    umsh_node::forwards(
        NodeRole::from_byte(role),
        NodeCapabilities::from_bits_truncate(capabilities),
    )
}

/// The outline of what a node says it is: a node that chats, a repeater
/// or bridge, or anything else, which a node known by nothing but its
/// address is too.
pub(super) fn shape(kept: Option<&PeerRecord>) -> PeerShape {
    let Some(&[role, capabilities]) = kept.and_then(|kept| kept.identity.get(..2)) else {
        return PeerShape::Hexagon;
    };
    match NodeRole::from_byte(role) {
        NodeRole::Repeater | NodeRole::Bridge => PeerShape::Triangle,
        NodeRole::Chat => PeerShape::Circle,
        _ if NodeCapabilities::from_bits_truncate(capabilities)
            .contains(NodeCapabilities::TEXT_MESSAGES) =>
        {
            PeerShape::Circle
        }
        _ => PeerShape::Hexagon,
    }
}

/// Of four bars, how strongly a node is heard, by the signal-to-noise
/// ratio in centibels.
pub(super) fn bars(snr_centibels: i16) -> u8 {
    match snr_centibels {
        50.. => 4,
        0.. => 3,
        -50.. => 2,
        _ => 1,
    }
}

/// How far away a heard node is, as Find says it.
/// The identity a link to `kept` carries. Their own signed identity goes
/// whole, which a receiver can check, unless it places a mobile node: a
/// mobile node's position is never passed on, so its identity goes
/// without it, and so unsigned. An unsigned identity goes as it is known,
/// with the name it is known by, and without a solicited reply's nonce.
/// `None` where nothing is known of them.
fn shared_identity(kept: &PeerRecord) -> Option<alloc::vec::Vec<u8>> {
    let mut identity = match NodeIdentityPayload::from_bytes(&kept.identity) {
        Ok(identity) => identity,
        Err(_) => NodeIdentityPayload {
            role: NodeRole::Unspecified,
            capabilities: NodeCapabilities::empty(),
            name: None,
            location: None,
            altitude_m: None,
            timestamp: None,
            supported_regions: None,
            nonce: None,
            signature: None,
        },
    };
    let mobile = identity.capabilities.contains(NodeCapabilities::MOBILE);
    let placed = identity.location.is_some() || identity.altitude_m.is_some();
    if identity.signature.is_some() && !(mobile && placed) {
        return Some(kept.identity.to_vec());
    }
    if mobile {
        identity.location = None;
        identity.altitude_m = None;
    }
    identity.signature = None;
    identity.nonce = None;
    if identity.name.is_none() {
        identity.name = kept.name.as_deref().map(alloc::string::String::from);
    }
    if kept.identity.is_empty() && identity.name.is_none() {
        return None;
    }
    let mut out = [0u8; IDENTITY_MAX];
    let len = identity.encode_fitting(&mut out).ok()?;
    Some(out[..len].to_vec())
}

fn distance(hops: Option<u8>) -> String<12> {
    match hops {
        Some(1) => String::try_from("Nearby").unwrap_or_default(),
        Some(hops) => model::hops_text(hops),
        None => String::new(),
    }
}

/// `seconds` ago, as a list says it, such as `5m`.
pub(crate) fn short_age(seconds: u32) -> Age {
    model::age(Some(0), Some(seconds))
}

/// `seconds` ago, as a peer's screen says it, such as `5 min ago`.
pub(super) fn long_age(seconds: u32) -> String<12> {
    const MINUTE: u32 = 60;
    const HOUR: u32 = 60 * MINUTE;
    const DAY: u32 = 24 * HOUR;
    const WEEK: u32 = 7 * DAY;
    let mut age = String::new();
    match seconds {
        0..MINUTE => _ = age.push_str("Just now"),
        MINUTE..HOUR => _ = write!(age, "{} min ago", seconds / MINUTE),
        HOUR..DAY => _ = write!(age, "{} hr ago", seconds / HOUR),
        DAY..WEEK if seconds < 2 * DAY => _ = age.push_str("1 day ago"),
        DAY..WEEK => _ = write!(age, "{} days ago", seconds / DAY),
        _ => _ = write!(age, "{} wk ago", seconds / WEEK),
    }
    age
}

/// How a session that ended for `why` reads.
fn ended(why: PfsEndReason) -> SecrecyOutcome {
    match why {
        PfsEndReason::Expired => SecrecyOutcome::Expired,
        PfsEndReason::EndedByPeer => SecrecyOutcome::EndedByPeer,
        PfsEndReason::Undelivered | PfsEndReason::Retired => SecrecyOutcome::Unanswered,
    }
}

/// How an attempt that failed for `why` reads.
fn failed(why: PfsFailure) -> SecrecyOutcome {
    match why {
        PfsFailure::Timeout => SecrecyOutcome::NoResponse,
        PfsFailure::Capacity => SecrecyOutcome::TooMany,
        PfsFailure::Send => SecrecyOutcome::NotSent,
        PfsFailure::SessionMissing | PfsFailure::Crypto | PfsFailure::Other => {
            SecrecyOutcome::Failed
        }
    }
}

/// How long a session has left, such as `42 min` or `7 hr`: whole minutes,
/// rounded up, and whole hours from two hours on.
fn duration(ms: u64) -> String<12> {
    const MINUTE: u64 = 60_000;
    let minutes = ms.div_ceil(MINUTE);
    let mut text = String::new();
    if minutes < 120 {
        _ = write!(text, "{minutes} min");
    } else {
        _ = write!(text, "{} hr", minutes / 60);
    }
    text
}

/// How a session with forward secrecy is asked for and ended. A request
/// also asks for an acknowledgment, as a message does, so it is retried and
/// what waits on it can show who carried it.
fn secrecy_options() -> SendOptions {
    with_flood_reach(SendOptions::default(), FLOOD_HOPS)
}
