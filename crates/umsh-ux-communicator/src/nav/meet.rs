//! Add peer: its session, which is open while it is shown, the devices it
//! lists and where focus goes among them, what picking one does, and how
//! an exchange moves between the radar and the code.
//!
//! Picking a device does what iOS's tap does ([`radar::gesture`]): it
//! accepts a device that asks, withdraws our own ask, or asks anyone
//! else. Backspace declines the device focused if it asks, withdraws our
//! ask, backs out of an exchange, or lets go of a notice first, and leaves
//! only when nothing is under way.

use heapless::Vec;
use umsh_embedded_gui::{FocusKey, FocusState, KeyResponse, Move, Point};
use umsh_sound::Cue;

use super::{Screen, keys};
use crate::input::Arrow;
use crate::model::{Exchange, ExchangeEnd, MAX_NEARBY, NearbyDevice, NearbyId, State};
use crate::radar::{self, Entry, Gesture, MeetNotice, MeetView, Placed, Role, SLOTS};

/// The devices Add peer lists, and the one an attempt is with when it is
/// no longer listed.
pub type Entries = Vec<Entry, { MAX_NEARBY + 1 }>;

/// What Add peer listed before the node was read again: each device's id
/// and color, the own color, and the device the exchange was with.
struct Before {
    listed: Vec<(NearbyId, u32), { MAX_NEARBY + 1 }>,
    own: Option<u32>,
    with: Option<NearbyDevice>,
    slots: Vec<Placed, SLOTS>,
}

impl State {
    /// Shows Add peer. Its session is open while it is shown.
    pub fn open_add_peer(&mut self) {
        _ = self.screens.push(Screen::Nearby {
            focus: FocusState::requesting(keys::SHOW_MY_CODE),
        });
        self.settle_meet();
    }

    /// Shows Enter address, its field focused, so typing starts the
    /// address.
    pub fn open_enter_address(&mut self) {
        if self.saved_only() {
            return;
        }
        _ = self.screens.push(Screen::EnterAddress {
            text: super::PeerText::new(),
            focus: FocusState::requesting(keys::PEER_FIELD),
        });
        self.settle_meet();
    }

    /// Shows this node's code, from Add peer.
    pub fn show_my_code(&mut self) {
        self.open_identity_code();
        self.settle_meet();
    }

    /// Asks `device`, listed on Add peer, to exchange contacts.
    pub fn ask_to_exchange(&mut self, device: NearbyId) {
        if self.node.ask_to_exchange(device) {
            self.refresh_meet();
        }
    }

    /// Picks `device` on Add peer: what that does depends on the exchange
    /// under way ([`radar::gesture`]).
    pub fn pick_device(&mut self, device: NearbyId) {
        match radar::gesture(device, &self.meet.exchange) {
            Gesture::Ask(id) => self.ask_to_exchange(id),
            Gesture::Withdraw => {
                if self.node.withdraw_ask() {
                    self.refresh_meet();
                }
            }
            Gesture::Ignore => {}
        }
    }

    /// Backspace, or the header's back, on Add peer, the first of these
    /// that applies: declines the device focused if it asks, withdraws our
    /// ask, backs out of the exchange under way, or lets go of the notice
    /// shown, and stays; leaves only when none applies, and not just after
    /// any of them.
    pub fn add_peer_back(&mut self) {
        if let Some(asker) = self.focused_device().filter(|d| d.asks)
            && self.node.decline_ask(asker.id)
        {
            self.guard_back();
            self.refresh_meet();
        } else if matches!(self.meet.exchange, Exchange::Asking(_)) && self.node.withdraw_ask() {
            self.guard_back();
            self.refresh_meet();
        } else if matches!(self.meet.exchange, Exchange::Accepted(_)) {
            self.back_out();
        } else if self.meet_view.notice.is_some() {
            self.dismiss_meet_notice();
        } else if self.uptime >= self.meet_view.back_guard_until {
            _ = self.back();
        }
    }

    /// The device listed on Add peer that focus is on, or is asked to be.
    fn focused_device(&self) -> Option<NearbyDevice> {
        let focus = self.screen().focus();
        let key = focus.pending().or(focus.current())?;
        let devices = &self.meet.devices;
        let id = keys::nearby_of(key, devices.iter().map(|d| d.id))?;
        devices.iter().find(|d| d.id == id).copied()
    }

    /// Backs out of the code, which ends the exchange for both, back to
    /// Add peer.
    pub fn leave_comparison(&mut self) {
        self.back_out();
    }

    /// Our holder compared the codes.
    pub fn confirm_code(&mut self, same: bool) {
        self.node.confirm_code(same);
        self.refresh_meet();
    }

    /// Backs out of the exchange under way, and opens Add peer again under
    /// a new key.
    fn back_out(&mut self) {
        self.node.cancel_exchange();
        self.reopen_meet();
    }

    fn reopen_meet(&mut self) {
        self.guard_back();
        self.node.open_meet();
        self.refresh_meet();
    }

    /// A Backspace soon after this one does not leave Add peer.
    fn guard_back(&mut self) {
        self.meet_view.back_guard_until = self.uptime + radar::BACK_GUARD_MS;
    }

    /// A key or touch lets go of the notice of an ending: a Backspace
    /// soon after does not leave.
    pub(crate) fn dismiss_meet_notice(&mut self) {
        self.guard_back();
        self.close_meet_notice();
    }

    /// Lets go of the notice of an ending. After an exchange's, Add peer
    /// opens again under a new key; an ask's kept the session.
    fn close_meet_notice(&mut self) {
        let Some(notice) = self.meet_view.notice.take() else {
            return;
        };
        if notice.reopen {
            self.node.open_meet();
        }
        self.refresh_meet();
    }

    /// Lets go of what Add peer showed for a time, by `now`: the notice
    /// of an ending, and the own color growing in.
    pub(crate) fn expire_meet(&mut self, now: u64) {
        if self.meet_view.notice.is_some_and(|n| n.until <= now) {
            self.close_meet_notice();
        }
        if self
            .meet_view
            .grow
            .is_some_and(|(_, at)| now >= at + radar::GROW_START_MS + radar::GROW_MS)
        {
            self.meet_view.grow = None;
        }
    }

    /// The devices Add peer lists, oldest first, as iOS lists them: each
    /// device heard, by whether it asks, and the one our ask or an
    /// attempt is with, added when it is not listed.
    #[must_use]
    pub fn meet_entries(&self) -> Entries {
        let mut entries: Entries = self
            .meet
            .devices
            .iter()
            .map(|&device| Entry {
                device,
                role: if device.asks {
                    Role::Asking
                } else {
                    Role::Listed
                },
            })
            .collect();
        if let Exchange::Asking(device) | Exchange::Accepted(device) = self.meet.exchange {
            let role = Role::Awaited;
            match entries.iter_mut().find(|e| e.device.id == device.id) {
                Some(entry) => entry.role = role,
                None => _ = entries.push(Entry { device, role }),
            }
        }
        entries
    }

    /// The device asked, or accepted, whose arc turns on the radar: only
    /// while the radar is shown on a lit panel.
    fn meet_awaited(&self) -> Option<NearbyId> {
        if self.dark || self.meet_view.crowd || !matches!(self.screen(), Screen::Nearby { .. }) {
            return None;
        }
        self.meet_entries()
            .iter()
            .find(|e| e.role == Role::Awaited)
            .map(|e| e.device.id)
    }

    /// When Add peer next changes by itself: the notice going, the own
    /// color growing in, the next hop of a device that asks, and with
    /// `arc`, the arc's next step.
    pub(crate) fn meet_deadline(&self, arc: bool) -> Option<u64> {
        let view = &self.meet_view;
        let grow = view.grow.map(|(_, at)| {
            let start = at + radar::GROW_START_MS;
            if self.uptime < start {
                start
            } else {
                start + radar::GROW_MS
            }
        });
        let hop = view
            .askers
            .iter()
            .filter(|_| !self.dark && !view.crowd)
            .map(|&(_, since)| radar::hop(since, self.uptime).until)
            .min();
        let arc = if arc {
            self.meet_awaited().map(|_| self.arc_step())
        } else {
            None
        };
        [view.notice.map(|n| n.until), grow, hop, arc]
            .into_iter()
            .flatten()
            .min()
    }

    fn arc_step(&self) -> u64 {
        (self.uptime / radar::ARC_STEP_MS + 1) * radar::ARC_STEP_MS
    }

    /// The arc to paint again at `now`, when its step is all that is due:
    /// it turns without the screen being built again.
    #[must_use]
    pub fn meet_arc_tick(&self, now: u64) -> Option<FocusKey> {
        let id = self.meet_awaited()?;
        if self.arc_step() > now || self.deadline(false).is_some_and(|due| due <= now) {
            return None;
        }
        Some(keys::nearby_arc(id))
    }

    /// A turn of the wheel, or a roll of the trackball, on Add peer. The
    /// arrows move between the radar's devices by where they are, and from
    /// the other ways back to the nearest; the rows of a crowd wrap to the
    /// other ways and back, as a list built only near its view cannot.
    pub(crate) fn turn_add_peer(&mut self, to: Move) -> KeyResponse {
        self.meet_view.turned = true;
        let Some(at) = self.screen().focus().current() else {
            return KeyResponse::Ignored;
        };
        let entries = self.meet_entries();
        let next = if self.meet_view.crowd {
            if let Some(i) = entries.iter().position(|e| keys::nearby(e.device.id) == at) {
                self.meet_view.crowd_row = i as u8;
            }
            let row = |entry: Option<&Entry>| entry.map(|e| keys::nearby(e.device.id));
            let (first, last) = (row(entries.first()), row(entries.last()));
            match to {
                Move::Next if at == keys::ENTER_ADDRESS => first,
                Move::Next if Some(at) == last => Some(keys::SHOW_MY_CODE),
                // Enter address is not offered while only saved peers
                // are reached.
                Move::Previous if Some(at) == first && self.saved_only() => {
                    Some(keys::SHOW_MY_CODE)
                }
                Move::Previous if Some(at) == first => Some(keys::ENTER_ADDRESS),
                Move::Next if at == keys::SHOW_MY_CODE && self.saved_only() => first,
                Move::Previous if at == keys::SHOW_MY_CODE => last,
                _ => None,
            }
        } else {
            let arrow = match to {
                Move::Up => Arrow::Up,
                Move::Down => Arrow::Down,
                Move::Left => Arrow::Left,
                Move::Right => Arrow::Right,
                _ => return KeyResponse::Ignored,
            };
            self.toward_device(&entries, at, arrow)
        };
        match next {
            Some(key) => {
                self.focus().request(key);
                KeyResponse::Handled
            }
            None => KeyResponse::Ignored,
        }
    }

    /// The device on the radar a roll toward `arrow` from `at` reaches.
    fn toward_device(&self, entries: &[Entry], at: FocusKey, arrow: Arrow) -> Option<FocusKey> {
        let g = radar::geometry(self.metrics());
        let slots = &self.meet_view.slots;
        let candidates: Vec<(FocusKey, Point), SLOTS> = slots
            .iter()
            .map(|p| {
                let nearness = entries
                    .iter()
                    .find(|e| e.device.id == p.id)
                    .and_then(|e| e.device.nearness);
                (keys::nearby(p.id), radar::position(&g, p.slot, nearness))
            })
            .collect();
        let from = if at == keys::SHOW_MY_CODE || at == keys::ENTER_ADDRESS {
            if arrow != Arrow::Left {
                return None;
            }
            radar::way(&g, u8::from(at == keys::ENTER_ADDRESS))
        } else {
            candidates.iter().find(|&&(key, _)| key == at)?.1
        };
        let others: Vec<(FocusKey, Point), SLOTS> = candidates
            .into_iter()
            .filter(|&(key, _)| key != at)
            .collect();
        radar::toward(from, arrow, &others)
    }

    /// Reads Add peer again from the node, and follows where it went.
    pub(crate) fn refresh_meet(&mut self) {
        let before = Before {
            listed: self
                .meet_entries()
                .iter()
                .map(|e| (e.device.id, e.device.color))
                .collect(),
            own: self.meet.own_color,
            with: self.meet.with,
            slots: self.meet_view.slots.clone(),
        };
        self.node.meet(&mut self.meet);
        self.follow_meet(&before);
    }

    /// Keeps Add peer's session open while it or the code is shown and the
    /// interface is unlocked, and closed otherwise. Whatever opens it
    /// again opens a new one, and Add peer starts over.
    pub(crate) fn settle_meet(&mut self) {
        let shown = !self.lock.locked
            && matches!(
                self.screen(),
                Screen::Nearby { .. } | Screen::Exchange { .. }
            );
        let open = self.meet.exchange != Exchange::Closed;
        if shown && !open {
            self.meet_view = MeetView::new();
            self.node.open_meet();
        } else if !shown && open {
            self.meet_view = MeetView::new();
            self.node.close_meet();
        } else {
            return;
        }
        self.refresh_meet();
    }

    /// Follows the exchange: between the radar and the code, the notice
    /// of an ending, and focus jumping once to a device that starts to
    /// ask.
    fn follow_meet(&mut self, before: &Before) {
        let nearby = matches!(self.screen(), Screen::Nearby { .. });
        let exchange = matches!(self.screen(), Screen::Exchange { .. });
        if !nearby && !exchange {
            return;
        }
        if let Exchange::Exchanged(member) = &self.meet.exchange {
            let member = member.clone();
            // Met in person: they may be saved, whatever the limits.
            self.met(&member);
            self.screens.truncate(1);
            self.settle();
            self.show_known(member);
            return;
        }
        let entries = self.place_devices(before);
        if nearby
            && let (Some(old), Some(new)) = (before.own, self.meet.own_color)
            && old != new
        {
            self.meet_view.grow = Some((old, self.uptime));
        }
        let uptime = self.uptime;
        match self.meet.exchange {
            Exchange::Comparing { sent, .. } => {
                self.meet_view.askers.clear();
                if nearby {
                    self.swap_meet(Screen::Exchange {
                        focus: FocusState::requesting(keys::SAME),
                    });
                    self.meet_view.guard_until = uptime + radar::PRESS_GUARD_MS;
                    self.forget_press();
                } else if !sent && !self.meet_focused(&[keys::SAME, keys::DIFFERENT]) {
                    self.focus().request(keys::SAME);
                }
            }
            // The session could not be set up: it stays so until Add peer
            // opens again.
            Exchange::Ended(ExchangeEnd::Failed) if self.meet.with.is_none() => {
                self.meet_view.broken = true;
                self.meet_view.askers.clear();
                if exchange {
                    self.swap_meet(Screen::Nearby {
                        focus: FocusState::requesting(keys::SHOW_MY_CODE),
                    });
                }
            }
            Exchange::Ended(end) => {
                self.meet_view.askers.clear();
                if exchange {
                    self.swap_meet(Screen::Nearby {
                        focus: FocusState::new(),
                    });
                }
                if self.meet_view.notice.is_none() {
                    let with = self.meet.with;
                    self.meet_view.notice = Some(MeetNotice {
                        end,
                        with,
                        until: uptime + radar::NOTICE_MS,
                        reopen: true,
                    });
                    self.forget_press();
                    self.focus_past(with.or(before.with), before, &entries);
                }
            }
            Exchange::Idle | Exchange::Opening => {
                // Our own back out of the code.
                if exchange {
                    self.swap_meet(Screen::Nearby {
                        focus: FocusState::new(),
                    });
                    self.focus_past(before.with, before, &entries);
                }
                if self.meet.exchange == Exchange::Idle {
                    self.meet_view.broken = false;
                    self.focus_first_device(&entries);
                }
                self.follow_asks();
            }
            Exchange::Asking(_) => self.follow_asks(),
            Exchange::Accepted(_) => self.meet_view.askers.clear(),
            Exchange::Closed | Exchange::Exchanged(_) => {}
        }
    }

    /// Follows the devices that ask and how our own ask last ended: each
    /// device that starts to ask hops on its own phase, and chimes; focus
    /// jumps to it unless it is on a device that asks already; and an
    /// ask's ending shows its notice once.
    fn follow_asks(&mut self) {
        let uptime = self.uptime;
        let devices = &self.meet.devices;
        let askers = &mut self.meet_view.askers;
        askers.retain(|&(color, _)| devices.iter().any(|d| d.asks && d.color == color));
        let mut fresh: Vec<NearbyDevice, MAX_NEARBY> = Vec::new();
        for device in devices.iter().filter(|d| d.asks) {
            if !askers.iter().any(|&(color, _)| color == device.color) {
                let others: Vec<u64, MAX_NEARBY> = askers.iter().map(|&(_, at)| at).collect();
                _ = askers.push((device.color, radar::hop_since(uptime, &others)));
                _ = fresh.push(*device);
            }
        }
        if let Some(&newest) = fresh.last() {
            self.chime(Cue::Direct);
            // Focus on a device that asked before stays; on one that just
            // started to ask, it stays too, guarded as a jump is.
            let focused = self.focused_device().filter(|d| d.asks);
            let asked_before = focused.is_some_and(|d| !fresh.iter().any(|f| f.id == d.id));
            if !asked_before && !matches!(self.screen(), Screen::Exchange { .. }) {
                let device = focused.unwrap_or(newest);
                self.meet_view.guard_until = uptime + radar::PRESS_GUARD_MS;
                self.focus().request(keys::nearby(device.id));
                self.forget_press();
            }
        }
        match self.meet.ask_end {
            Some(end) if self.meet_view.ask_end_seen != Some(end.seq) => {
                self.meet_view.ask_end_seen = Some(end.seq);
                if self.meet_view.notice.is_none() {
                    self.meet_view.notice = Some(MeetNotice {
                        end: end.reason,
                        with: Some(end.device),
                        until: uptime + radar::NOTICE_MS,
                        reopen: false,
                    });
                    self.forget_press();
                }
            }
            Some(_) => {}
            None => self.meet_view.ask_end_seen = None,
        }
    }

    /// Places the devices listed on the radar, keeping each where it was,
    /// switches between the radar and rows, and moves focus off a device
    /// that went. Returns what is listed.
    fn place_devices(&mut self, before: &Before) -> Entries {
        let entries = self.meet_entries();
        let listed: Vec<(NearbyId, u32), { MAX_NEARBY + 1 }> = entries
            .iter()
            .map(|e| (e.device.id, e.device.color))
            .collect();
        radar::place(&mut self.meet_view.slots, &listed);
        self.meet_view.crowd = radar::crowded(self.meet_view.crowd, entries.len());
        let focus = self.screen().focus();
        let gone = focus
            .pending()
            .or(focus.current())
            .and_then(|key| keys::nearby_of(key, before.listed.iter().map(|&(id, _)| id)))
            .filter(|&id| !listed.iter().any(|&(listed, _)| listed == id));
        if let Some(id) = gone {
            let color = before.listed.iter().find(|&&(at, _)| at == id).map(|p| p.1);
            // The same device, listed under its own id once its Hello
            // came after its ask.
            match entries.iter().find(|e| Some(e.device.color) == color) {
                Some(same) => self.focus().request(keys::nearby(same.device.id)),
                None => {
                    let key = self.past(id, before, &entries);
                    self.focus().request(key);
                }
            }
        }
        entries
    }

    /// Focus after the device `gone` went or its exchange ended: the next
    /// device clockwise on the radar, the next row in a crowd, or My code.
    fn past(&self, gone: NearbyId, before: &Before, entries: &[Entry]) -> FocusKey {
        let device = if self.meet_view.crowd {
            let row = |i: usize| entries.get(i).map(|e| e.device.id);
            match entries.iter().position(|e| e.device.id == gone) {
                Some(at) if entries.len() > 1 => row((at + 1) % entries.len()),
                Some(_) => None,
                None => before
                    .listed
                    .iter()
                    .position(|&(id, _)| id == gone)
                    .and_then(|at| row(at).or(entries.last().map(|e| e.device.id))),
            }
        } else {
            let slots = &self.meet_view.slots;
            let next = before
                .slots
                .iter()
                .find(|p| p.id == gone)
                .and_then(|p| radar::next_clockwise(slots, p.slot));
            next.or_else(|| radar::order(slots).first().copied())
                .map(|p| p.id)
                .filter(|&id| id != gone)
        };
        device.map_or(keys::SHOW_MY_CODE, keys::nearby)
    }

    /// Moves focus past the device an exchange was with, if it was there,
    /// or nowhere.
    fn focus_past(&mut self, with: Option<NearbyDevice>, before: &Before, entries: &[Entry]) {
        let focus = self.screen().focus();
        let at = focus.pending().or(focus.current());
        let on_it = with.is_some_and(|d| at == Some(keys::nearby(d.id)));
        if at.is_none() || on_it {
            let key = with.map_or(keys::SHOW_MY_CODE, |d| self.past(d.id, before, entries));
            self.focus().request(key);
        }
    }

    /// The first device to appear takes focus, until the holder turns:
    /// from nothing, or from My code, where focus rests with nobody near.
    fn focus_first_device(&mut self, entries: &[Entry]) {
        let focus = self.screen().focus();
        let at = focus.pending().or(focus.current());
        if !self.meet_view.turned
            && (at.is_none() || at == Some(keys::SHOW_MY_CODE))
            && let Some(first) = entries.first()
        {
            self.focus().request(keys::nearby(first.device.id));
        }
    }

    /// Whether focus is, or is asked to be, on one of `keys`.
    fn meet_focused(&self, keys: &[FocusKey]) -> bool {
        let focus = self.screen().focus();
        focus
            .pending()
            .or(focus.current())
            .is_some_and(|key| keys.contains(&key))
    }

    /// Shows `screen` in place of the radar or the code.
    fn swap_meet(&mut self, screen: Screen) {
        if let Some(top) = self.screens.last_mut() {
            *top = screen;
        }
    }

    /// A press or touch under way does nothing, held or let go: focus
    /// moved, or the screen changed, under it. The interface is told the
    /// touch was canceled ([`State::forgotten_touch`]), or its own hold
    /// would still press what the finger rests on.
    pub(crate) fn forget_press(&mut self) {
        self.press = None;
        if let Some(hold) = self.touch.take() {
            self.forgotten_touch = Some(hold.at);
        }
    }
}
