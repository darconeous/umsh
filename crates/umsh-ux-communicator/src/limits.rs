//! Limits on the device's own interface, as the interface keeps to them:
//! what each level covers, the PIN that lifts them until the device locks,
//! a new PIN typed twice, and the administrators.
//!
//! The device's session enforces the limits; the interface asks for the
//! PIN before it does what they cover, so that a refusal is never what the
//! user meets first. Everything here reads the node as it is: without the
//! `limits` feature, nothing is ever limited.

use heapless::String;
use umsh_embedded_gui::FocusState;

use crate::model::{
    ChatId, Limits, LimitsLevel, Member, PeerId, Section, Shareable, State, Unlock,
};
use crate::nav::{Ask, ChatMenu, DeviceConfirm, DevicePage, Screen, keys};

/// A PIN, as it is typed. Its `Debug` says only how long it is, so that a
/// screen logged or asserted on never shows it.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct PinText(String<PIN_MAX>);

impl PinText {
    #[must_use]
    pub const fn new() -> Self {
        Self(String::new())
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Adds `digit`, while there is room for it. Returns whether it was.
    pub fn push(&mut self, digit: char) -> bool {
        digit.is_ascii_digit() && self.0.push(digit).is_ok()
    }

    pub fn pop(&mut self) -> Option<char> {
        self.0.pop()
    }

    pub fn clear(&mut self) {
        self.0.clear();
    }
}

impl core::fmt::Debug for PinText {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "PinText({} digits)", self.0.len())
    }
}

/// The fewest digits a PIN has, and the most.
pub const PIN_MIN: usize = 4;
pub const PIN_MAX: usize = 8;

/// What the PIN is being entered to do, done once it is accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Guarded {
    Identity,
    Groups,
    Radio,
    Bluetooth,
    Wifi,
    Gnss,
    Limits,
    /// Limiting the device to a level, from Limits.
    Level(LimitsLevel),
    ChangePin,
    Admins,
    /// Add administrator's saved peers.
    PickAdmin,
    AddAdmin(PeerId),
    /// Removing the administrator at an index, confirmed.
    RemoveAdmin(u8),
    FactoryReset,
    /// The Clock screen's Set automatically, Date and time, and Time zone.
    ClockAutomatic,
    SetTime,
    Zone,
    /// Leaving the group shown.
    Leave,
    /// Leaving the group whose menu is open over the Chats list.
    LeaveChat,
    /// Joining the group on the join screen.
    Join,
    /// Opening the invitation in the message whose actions are open.
    Invitation,
    /// Opening the contact in the message whose actions are open.
    Contact,
    /// Forgetting the peer shown.
    Forget,
    /// Setting the battery's gauge up.
    GaugeSetup,
    /// Battery's Charge limit.
    ChargeLimit,
    /// Battery's Advanced.
    BatteryAdvanced,
}

impl Guarded {
    /// The lowest level that covers it.
    #[must_use]
    pub const fn level(self) -> LimitsLevel {
        match self {
            Self::Contact | Self::Forget => LimitsLevel::Supervised,
            _ => LimitsLevel::Settings,
        }
    }

    /// The PIN screen's title: where it leads.
    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::Identity => "Identity",
            Self::Groups => "Groups",
            Self::Radio => "Radio",
            Self::Bluetooth => "Bluetooth",
            Self::Wifi => "Wi-Fi",
            Self::Gnss => "GNSS",
            Self::Limits
            | Self::Level(_)
            | Self::ChangePin
            | Self::Admins
            | Self::PickAdmin
            | Self::AddAdmin(_)
            | Self::RemoveAdmin(_) => "Limits",
            Self::FactoryReset => "Factory reset",
            Self::ClockAutomatic => "Clock",
            Self::SetTime => "Date and time",
            Self::Zone => "Time zone",
            Self::Leave | Self::LeaveChat => "Leave",
            Self::Join | Self::Invitation => "Join",
            Self::Contact => "Contact",
            Self::Forget => "Forget",
            Self::GaugeSetup | Self::ChargeLimit | Self::BatteryAdvanced => "Battery",
        }
    }
}

/// What the PIN screen says under the digits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PinNote {
    #[default]
    None,
    /// The device is checking it.
    Checking,
    /// Not the PIN.
    Wrong,
    /// Too many wrong ones: the wait the node counts down.
    Wait,
    /// A new PIN typed again differently.
    Differ,
}

/// The name a level goes by.
#[must_use]
pub const fn level_name(level: LimitsLevel) -> &'static str {
    match level {
        LimitsLevel::Off => "Off",
        LimitsLevel::Settings => "Settings",
        LimitsLevel::Supervised => "Supervised",
    }
}

/// The levels, as the Limits screen lists them.
pub const LEVELS: [LimitsLevel; 3] = [
    LimitsLevel::Off,
    LimitsLevel::Settings,
    LimitsLevel::Supervised,
];

/// How many dots the PIN screen shows for `typed` digits: four at least,
/// one past those typed, and never more than a PIN holds.
#[must_use]
pub const fn dots(typed: usize) -> usize {
    let shown = typed + 1;
    if shown < PIN_MIN {
        PIN_MIN
    } else if shown > PIN_MAX {
        PIN_MAX
    } else {
        shown
    }
}

/// `seconds` as minutes and seconds.
#[must_use]
pub fn wait_text(seconds: u32) -> String<16> {
    let mut text = String::new();
    _ = core::fmt::write(
        &mut text,
        format_args!("{}:{:02}", seconds / 60, seconds % 60),
    );
    text
}

impl State {
    /// How the device's own interface is limited; `None` where it cannot
    /// be.
    #[must_use]
    pub fn limits(&self) -> Option<Limits> {
        #[cfg(feature = "limits")]
        {
            self.node.limits()
        }
        #[cfg(not(feature = "limits"))]
        {
            None
        }
    }

    /// Whether what `level` covers needs the PIN now.
    #[must_use]
    pub fn limited(&self, level: LimitsLevel) -> bool {
        !self.limits_pass && self.limits().is_some_and(|limits| limits.covers(level))
    }

    /// Whether only saved peers are reached: what exists only to reach
    /// others is not shown.
    #[must_use]
    pub fn saved_only(&self) -> bool {
        self.limited(LimitsLevel::Supervised)
    }

    /// Whether the direct chat or group `chat` is shown: any, unless only
    /// saved peers are reached.
    #[must_use]
    pub fn chat_shown(&self, chat: ChatId) -> bool {
        !self.saved_only()
            || self
                .node
                .chat_member(chat)
                .is_none_or(|member| member.saved)
    }

    /// How many chats the Chats list shows.
    #[must_use]
    pub fn shown_chat_count(&self) -> usize {
        let count = self.node.chat_count();
        if !self.saved_only() {
            return count;
        }
        (0..count)
            .filter(|&index| self.node.chat_at(index).is_some_and(|c| self.chat_shown(c)))
            .count()
    }

    /// The chat `index` places down the Chats list.
    #[must_use]
    pub fn shown_chat_at(&self, index: usize) -> Option<ChatId> {
        if !self.saved_only() {
            return self.node.chat_at(index);
        }
        (0..self.node.chat_count())
            .filter_map(|at| self.node.chat_at(at))
            .filter(|&chat| self.chat_shown(chat))
            .nth(index)
    }

    /// How many requests are shown: none, while only saved peers are
    /// reached.
    #[must_use]
    pub fn shown_request_count(&self) -> usize {
        if self.saved_only() {
            0
        } else {
            self.node.request_count()
        }
    }

    /// How many nodes heard but not saved the Peers list shows.
    #[must_use]
    pub fn shown_heard_count(&self) -> usize {
        if self.saved_only() {
            0
        } else {
            self.node.heard_count()
        }
    }

    /// Whether `peer` may be messaged, saved, or asked for its identity.
    #[must_use]
    pub fn can_reach(&self, peer: PeerId) -> bool {
        !self.saved_only() || self.node.can_reach(peer)
    }

    /// Whether `member` may be messaged or asked for its identity.
    #[must_use]
    pub fn can_reach_member(&self, member: &Member) -> bool {
        !self.saved_only() || member.saved
    }

    /// Whether `member` may be saved: any, unless only saved peers are
    /// reached, when only the one just met in person may.
    #[must_use]
    pub fn may_save(&self, member: &Member) -> bool {
        !self.saved_only()
            || member.saved
            || member
                .address
                .as_ref()
                .is_some_and(|address| self.admitted.as_ref() == Some(address))
    }

    /// Where `member`'s page opens: on Message, or Request identity for
    /// one with no address, where they may be reached; else on Save peer
    /// where they may be saved; else on the page.
    #[must_use]
    pub(crate) fn member_focus(&self, member: &Member) -> umsh_embedded_gui::FocusKey {
        if self.can_reach_member(member) {
            if member.address.is_none() {
                keys::REQUEST_IDENTITY
            } else {
                keys::MESSAGE_MEMBER
            }
        } else if member.address.is_some() && self.may_save(member) {
            keys::SAVE_PEER
        } else {
            keys::READING
        }
    }

    /// Whether the kept peer `peer` may be saved.
    #[must_use]
    pub fn may_save_peer(&self, peer: PeerId) -> bool {
        !self.saved_only()
            || self.node.peer_detail(peer).is_some_and(|detail| {
                detail.saved || self.admitted.as_ref() == Some(&detail.address)
            })
    }

    /// The contact exchange in person just completed with `member`, who may
    /// be saved while only saved peers are reached, until the device
    /// locks.
    pub(crate) fn met(&mut self, member: &Member) {
        self.admitted.clone_from(&member.address);
    }

    /// Asks for the PIN before `then` while the limits cover it, doing
    /// `then` once it is accepted. Returns whether it asked: the caller
    /// does nothing more.
    pub(crate) fn guard(&mut self, then: Guarded) -> bool {
        if !self.limited(then.level()) {
            return false;
        }
        self.open_pin(then);
        true
    }

    /// Shows the PIN screen, its digits taking what is typed, to do
    /// `then`.
    fn open_pin(&mut self, then: Guarded) {
        if matches!(
            self.screen(),
            Screen::Device {
                page: DevicePage::Pin { .. },
                ..
            }
        ) {
            return;
        }
        // A PIN entered on a PIN screen left before it was answered is not
        // this one's answer.
        _ = self.node.unlock_outcome();
        let note = if self.node.unlock_wait() > 0 {
            PinNote::Wait
        } else {
            PinNote::None
        };
        _ = self.screens.push(Screen::Device {
            page: DevicePage::Pin {
                pin: PinText::new(),
                then,
                note,
            },
            focus: FocusState::requesting(keys::PIN_PAD),
        });
    }

    /// The PIN or new PIN being typed, and what is said under it.
    fn pin_mut(&mut self) -> Option<(&mut PinText, &mut PinNote)> {
        match self.screens.last_mut() {
            Some(Screen::Device {
                page: DevicePage::Pin { pin, note, .. } | DevicePage::NewPin { pin, note, .. },
                ..
            }) => Some((pin, note)),
            _ => None,
        }
    }

    /// A digit typed on the PIN screen, or the new PIN's.
    pub fn type_pin(&mut self, digit: char) {
        if !digit.is_ascii_digit() {
            return;
        }
        if let Some((pin, note)) = self.pin_mut() {
            if *note == PinNote::Checking {
                return;
            }
            if *note != PinNote::Wait {
                *note = PinNote::None;
            }
            _ = pin.push(digit);
        }
    }

    /// Backspace on the PIN screen: the last digit goes, or with none, the
    /// screen.
    pub fn erase_pin(&mut self) {
        let erased = self.pin_mut().is_some_and(|(pin, _)| pin.pop().is_some());
        if !erased {
            self.back();
        }
    }

    /// Enter, or a press, on the PIN screen or the new PIN's: the PIN goes
    /// to be checked, or is set.
    pub fn submit_pin(&mut self) {
        let Some(Screen::Device { page, .. }) = self.screens.last() else {
            return;
        };
        match page {
            DevicePage::Pin { pin, note, .. } => {
                if pin.len() < PIN_MIN || *note == PinNote::Checking {
                    return;
                }
                let pin = pin.clone();
                match self.node.unlock(pin.as_str()) {
                    Some(outcome) => self.unlocked(outcome),
                    None => {
                        if let Some((_, note)) = self.pin_mut() {
                            *note = PinNote::Checking;
                        }
                    }
                }
            }
            DevicePage::NewPin { .. } => self.submit_new_pin(),
            _ => {}
        }
    }

    /// What entering the PIN came to.
    fn unlocked(&mut self, outcome: Unlock) {
        // A wrong PIN that starts a wait says so at once.
        let waits = self.node.unlock_wait() > 0;
        let Some(Screen::Device {
            page: DevicePage::Pin { pin, then, note },
            ..
        }) = self.screens.last_mut()
        else {
            return;
        };
        pin.clear();
        match outcome {
            Unlock::Ok => {
                let then = *then;
                self.back();
                self.sync_limits();
                self.resume(then);
            }
            Unlock::Wrong if waits => *note = PinNote::Wait,
            Unlock::Wrong => *note = PinNote::Wrong,
            Unlock::Wait(_) => *note = PinNote::Wait,
        }
    }

    /// Does `then`, as the PIN just allowed.
    fn resume(&mut self, then: Guarded) {
        self.limits_pass = true;
        match then {
            Guarded::Identity => self.open_identity(),
            Guarded::Groups => self.open_groups(),
            Guarded::Radio => self.open_radio(),
            Guarded::Bluetooth => self.open_bluetooth(),
            Guarded::Wifi => self.open_wifi(),
            Guarded::Gnss => self.open_gnss(),
            Guarded::Limits => {
                // Asked from the Limits screen itself, it stays.
                if !matches!(
                    self.screen(),
                    Screen::Device {
                        page: DevicePage::Limits,
                        ..
                    }
                ) {
                    self.open_limits();
                }
            }
            Guarded::Level(level) => self.choose_limits(level),
            Guarded::ChangePin => self.open_change_pin(),
            Guarded::Admins => self.open_admins(),
            Guarded::PickAdmin => self.open_add_admin(),
            Guarded::AddAdmin(peer) => self.add_admin(peer),
            Guarded::RemoveAdmin(index) => self.remove_admin_at(index),
            Guarded::FactoryReset => self.ask_factory_reset(),
            Guarded::ClockAutomatic => self.toggle_clock_automatic(),
            Guarded::SetTime => self.open_set_time(),
            Guarded::Zone => self.open_zones(),
            Guarded::Leave => self.ask_leave(),
            Guarded::LeaveChat => self.ask_delete_chat(),
            Guarded::Join => self.join(),
            Guarded::Invitation => self.join_from_actions(),
            Guarded::Contact => self.view_contact_from_actions(),
            Guarded::Forget => self.ask_forget(),
            Guarded::GaugeSetup => self.ask_gauge_setup(),
            Guarded::ChargeLimit => self.open_charge_limit(),
            Guarded::BatteryAdvanced => self.open_battery_advanced(),
        }
        self.limits_pass = false;
    }

    /// Shows Limits, the level set focused.
    pub fn open_limits(&mut self) {
        if self.guard(Guarded::Limits) {
            return;
        }
        let level = self.limits().map_or(LimitsLevel::Off, |l| l.level);
        _ = self.screens.push(Screen::Device {
            page: DevicePage::Limits,
            focus: FocusState::requesting(keys::limits_level(level)),
        });
    }

    /// Limits the device's own interface to `level`: with no PIN set, a
    /// new one first.
    pub fn choose_limits(&mut self, level: LimitsLevel) {
        if self.guard(Guarded::Level(level)) {
            return;
        }
        let Some(limits) = self.limits() else {
            return;
        };
        if level == limits.level {
            return;
        }
        if level != LimitsLevel::Off && !limits.pin_set {
            self.open_new_pin(Some(level));
            return;
        }
        self.node.set_limits(level);
    }

    /// Asks for a new PIN, typed twice.
    pub fn open_change_pin(&mut self) {
        if self.guard(Guarded::ChangePin) {
            return;
        }
        self.open_new_pin(None);
    }

    fn open_new_pin(&mut self, level: Option<LimitsLevel>) {
        _ = self.screens.push(Screen::Device {
            page: DevicePage::NewPin {
                pin: PinText::new(),
                first: None,
                level,
                note: PinNote::None,
            },
            focus: FocusState::requesting(keys::PIN_PAD),
        });
    }

    /// The new PIN typed once: again, to be sure of it. Typed twice alike,
    /// it is set, and the level it was set for follows.
    fn submit_new_pin(&mut self) {
        let Some(Screen::Device {
            page:
                DevicePage::NewPin {
                    pin,
                    first,
                    level,
                    note,
                },
            ..
        }) = self.screens.last_mut()
        else {
            return;
        };
        if pin.len() < PIN_MIN {
            return;
        }
        match first.take() {
            None => {
                *first = Some(core::mem::take(pin));
                *note = PinNote::None;
            }
            Some(earlier) if earlier == *pin => {
                let level = *level;
                let new = core::mem::take(pin);
                self.back();
                self.node.set_limits_pin(new.as_str());
                self.pending_level = level;
                self.sync_limits();
            }
            // Typed differently: the second again.
            Some(earlier) => {
                *first = Some(earlier);
                pin.clear();
                *note = PinNote::Differ;
            }
        }
    }

    /// Shows Administrators, the first focused, or Add administrator.
    pub fn open_admins(&mut self) {
        if self.guard(Guarded::Admins) {
            return;
        }
        let first = if self.node.admin_count() > 0 {
            keys::admin(0)
        } else {
            keys::ADD_ADMIN
        };
        _ = self.screens.push(Screen::Device {
            page: DevicePage::Admins { confirm: None },
            focus: FocusState::requesting(first),
        });
    }

    /// Shows the saved peers an administrator may be added from.
    pub fn open_add_admin(&mut self) {
        if self.guard(Guarded::PickAdmin) {
            return;
        }
        let first = self
            .admin_candidates()
            .next()
            .map_or(keys::READING, keys::admin_pick);
        _ = self.screens.push(Screen::Device {
            page: DevicePage::AddAdmin,
            focus: FocusState::requesting(first),
        });
    }

    /// The saved peers who are not administrators yet, in list order.
    pub fn admin_candidates(&self) -> impl Iterator<Item = PeerId> + '_ {
        let node = self.node;
        (0..node.peer_count())
            .filter_map(move |index| node.peer_at(index))
            .filter(move |&peer| {
                !(0..node.admin_count())
                    .filter_map(|index| node.admin_at(index))
                    .any(|admin| admin.peer == Some(peer))
            })
    }

    /// Lets the saved `peer` manage the device, back on Administrators.
    pub fn add_admin(&mut self, peer: PeerId) {
        if self.guard(Guarded::AddAdmin(peer)) {
            return;
        }
        self.node.add_admin(peer);
        self.back();
        let index = self.node.admin_count().saturating_sub(1);
        self.focus().request(keys::admin(index));
    }

    /// Asks to confirm removing the administrator at `index`, Cancel
    /// focused.
    pub fn ask_remove_admin(&mut self, index: usize) {
        if let Some(Screen::Device {
            page: DevicePage::Admins { confirm },
            focus,
        }) = self.screens.last_mut()
        {
            *confirm = u8::try_from(index).ok();
            focus.request(keys::REMOVE_ADMIN_CANCEL);
        }
    }

    /// Keeps the administrator after all.
    pub fn cancel_remove_admin(&mut self) {
        if let Some(Screen::Device {
            page: DevicePage::Admins { confirm },
            focus,
        }) = self.screens.last_mut()
            && let Some(index) = confirm.take()
        {
            focus.request(keys::admin(usize::from(index)));
        }
    }

    /// Removes the administrator asked about, confirmed.
    pub fn remove_admin(&mut self) {
        let Some(Screen::Device {
            page: DevicePage::Admins { confirm },
            focus,
        }) = self.screens.last_mut()
        else {
            return;
        };
        let Some(index) = confirm.take() else {
            return;
        };
        focus.request(keys::ADD_ADMIN);
        self.remove_admin_at(index);
    }

    fn remove_admin_at(&mut self, index: u8) {
        if self.guard(Guarded::RemoveAdmin(index)) {
            return;
        }
        if let Some(admin) = self.node.admin_at(usize::from(index)) {
            self.node.remove_admin(&admin.address);
        }
    }

    /// Whether the limits are lifted by the PIN until the device locks.
    pub fn limits_open(&self) -> bool {
        self.limits()
            .is_some_and(|limits| limits.level != LimitsLevel::Off && limits.unlocked)
    }

    /// Keeps what shows of the limits with the node: the strip's open
    /// padlock, a PIN the device has answered, and a level waiting for its
    /// PIN to be set.
    pub(crate) fn sync_limits(&mut self) {
        self.status.limits_open = self.limits_open();
        let limits = self.limits();
        if let Some(Screen::Device {
            page:
                DevicePage::Pin {
                    note: PinNote::Checking,
                    ..
                },
            ..
        }) = self.screens.last()
            && let Some(outcome) = self.node.unlock_outcome()
        {
            self.unlocked(outcome);
        }
        if let Some(level) = self.pending_level
            && limits.is_some_and(|limits| limits.pin_set)
        {
            self.pending_level = None;
            self.node.set_limits(level);
        }
    }

    /// The PIN was refused: a level waiting for it waits no more.
    pub(crate) fn pin_refused(&mut self) {
        self.pending_level = None;
    }

    /// The device locked: the limits are back, and what they cover closes,
    /// whatever was over it.
    pub(crate) fn relock_limits(&mut self) {
        self.admitted = None;
        self.pending_level = None;
        let Some(limits) = self.limits() else {
            return;
        };
        self.node.relock();
        let level = limits.level;
        if let Some(index) = self
            .screens
            .iter()
            .position(|screen| self.closes(screen, level))
        {
            self.screens.truncate(index.max(1));
        }
        self.withdraw_covered_asks(level);
        self.sync_limits();
    }

    /// Whether locking at `level` closes `screen`: what the level covers,
    /// and, while only saved peers are reached, what reaches others.
    fn closes(&self, screen: &Screen, level: LimitsLevel) -> bool {
        match screen {
            Screen::Device { page, .. } => covered(page).is_some_and(|covers| covers <= level),
            Screen::Join { .. } => level >= LimitsLevel::Settings,
            _ if level < LimitsLevel::Supervised => false,
            Screen::Conversation { chat, .. } => {
                !self.chat_shown(*chat) || self.node.chat(*chat).is_some_and(|c| c.request)
            }
            Screen::Requests { .. } | Screen::EnterAddress { .. } => true,
            Screen::Ping { peer, .. } | Screen::Pfs { peer, .. } => !self.can_reach(*peer),
            _ => false,
        }
    }

    /// What was being confirmed that `level` covers is asked no more: a
    /// lock between asking and confirming does not let it through.
    fn withdraw_covered_asks(&mut self, level: LimitsLevel) {
        if level == LimitsLevel::Off {
            return;
        }
        let supervised = level >= LimitsLevel::Supervised;
        let leaving = match self.screens.first() {
            Some(Screen::Chats {
                menu: Some(ChatMenu::ConfirmDelete(chat)),
                ..
            }) if self.is_group(*chat) => Some(*chat),
            _ => None,
        };
        // A direct chat's menu whose chat the relock hides: it is not
        // offered for a row no longer listed.
        let hidden = match self.screens.first() {
            Some(Screen::Chats {
                menu: Some(menu), ..
            }) if supervised => {
                let chat = menu.chat();
                (!self.chat_shown(chat) || self.node.chat(chat).is_some_and(|c| c.request)).then(
                    || {
                        self.shown_chat_at(0)
                            .map_or(keys::rail(Section::Chats), keys::chat)
                    },
                )
            }
            _ => None,
        };
        for screen in &mut self.screens {
            match screen {
                Screen::Chats {
                    confirm,
                    menu,
                    peers_menu,
                    focus,
                    ..
                } => {
                    // Discover nearby and the heard nodes are not shown.
                    if supervised && peers_menu.take().is_some() {
                        focus.request(keys::ADD_PEER);
                    }
                    if matches!(
                        confirm,
                        Some(DeviceConfirm::FactoryReset | DeviceConfirm::Erase)
                    ) {
                        *confirm = None;
                        focus.request(keys::FACTORY_RESET);
                    }
                    if let Some(chat) = leaving {
                        *menu = None;
                        focus.request(keys::chat(chat));
                    } else if let Some(first) = hidden {
                        *menu = None;
                        focus.request(first);
                    }
                }
                Screen::Group { confirm, focus, .. } if *confirm == Some(Ask::Remove) => {
                    *confirm = None;
                    focus.request(keys::GROUP_LEAVE);
                }
                Screen::Device {
                    page: DevicePage::Battery { confirm },
                    focus,
                } if *confirm => {
                    *confirm = false;
                    focus.request(keys::GAUGE_SETUP);
                }
                Screen::Peer { confirm, focus, .. }
                    if supervised && *confirm == Some(Ask::Remove) =>
                {
                    *confirm = None;
                    focus.request(keys::PEER_FORGET);
                }
                _ => {}
            }
        }
    }

    /// Seconds until a PIN is checked again.
    #[must_use]
    pub fn pin_wait(&self) -> u32 {
        self.node.unlock_wait()
    }
}

/// The level that covers the Device screen `page`, if any does: the pages
/// a lock closes. Every page is named, so that a new one is placed on
/// purpose.
fn covered(page: &DevicePage) -> Option<LimitsLevel> {
    use crate::clock_settings::ClockPage;
    match page {
        DevicePage::Radio { .. }
        | DevicePage::Identity { .. }
        | DevicePage::Share {
            what: Shareable::Identity,
        }
        | DevicePage::Groups
        | DevicePage::AddGroup { .. }
        | DevicePage::Lora { .. }
        | DevicePage::Profiles
        | DevicePage::Frequency { .. }
        | DevicePage::LoraChoice { .. }
        | DevicePage::TransmitPower { .. }
        | DevicePage::Wifi { .. }
        | DevicePage::Bluetooth { .. }
        | DevicePage::Gnss
        | DevicePage::Limits
        | DevicePage::NewPin { .. }
        | DevicePage::Admins { .. }
        | DevicePage::AddAdmin
        | DevicePage::ChargeLimit
        | DevicePage::BatteryAdvanced { .. }
        | DevicePage::GaugeProfile { .. } => Some(LimitsLevel::Settings),
        DevicePage::Clock {
            page: ClockPage::SetTime { .. } | ClockPage::Zones { .. },
        } => Some(LimitsLevel::Settings),
        // A PIN being entered starts over.
        DevicePage::Pin { .. } => Some(LimitsLevel::Off),
        DevicePage::Clock {
            page: ClockPage::Main,
        }
        | DevicePage::Keyboard { .. }
        | DevicePage::RepeatDelay
        | DevicePage::RepeatRate
        | DevicePage::Trackball
        | DevicePage::Battery { .. }
        | DevicePage::Sounds { .. }
        | DevicePage::Display { .. }
        | DevicePage::AutoLock
        | DevicePage::Gamma { .. }
        | DevicePage::Statistics
        | DevicePage::About
        | DevicePage::Credits
        // A peer's or a group's code, which their own pages show.
        | DevicePage::Share {
            what: Shareable::Peer(_) | Shareable::Group(_),
        } => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A screen logged or asserted on never shows the PIN typed into it.
    #[test]
    fn a_pin_debugs_as_its_length_alone() {
        let mut pin = PinText::new();
        for digit in "2468".chars() {
            assert!(pin.push(digit));
        }
        assert!(!pin.push('x'));
        let shown = alloc_free_debug(&pin);
        assert!(!shown.contains("2468"), "{shown}");
        assert!(shown.contains('4'));
    }

    fn alloc_free_debug(pin: &PinText) -> String<32> {
        let mut text = String::new();
        _ = core::fmt::write(&mut text, format_args!("{pin:?}"));
        text
    }
}
