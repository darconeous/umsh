//! On-screen menu policy shared by every display tracker.
//!
//! The model is a tree three levels deep: a top level that reads, a
//! [`Level::Settings`] list that groups the subsystems, and one list per
//! subsystem holding the settings that change something. Each level is a
//! wrapping list of [`MenuItem`]s with a confirmation page in front of
//! the destructive entries. Each board enables the subset it can actually
//! perform via [`MenuItems`]; navigation skips whatever is not enabled,
//! so the same code drives a two-item Heltec menu and a full T-Echo tree
//! without either firmware knowing the other exists.
//!
//! Depth is fixed and known here rather than discovered at runtime, so
//! the cursor is one [`MenuItem`] and nothing else: an item knows its own
//! [`level`](MenuItem::level), and a level knows the entry that opens it.
//! That keeps [`UiModel`] `Copy`, which the display tasks rely on.
//!
//! The top level is a set of cards the user walks between: each of its
//! entries takes the whole panel while the cursor is on it. Every
//! level below it is a list, and reading an entry there takes a Select,
//! which opens a [`Page::Detail`]. Reading in place is a property of the
//! level rather than of the entry, and the top level is the exception—
//! a submenu that answered a question the moment the cursor crossed it
//! would make walking the list a way of asking questions.
//!
//! [`MenuItem::Home`] is the home item and is always enabled: it is
//! where boot lands after its splash, where an activated item returns to,
//! and where the display-attention lapse sends the user back to (see
//! [`crate::attention`]).

/// One resolved navigation gesture.
///
/// Boards with a single button map click / double-click / hold-release
/// onto the first three; boards with a D-pad map down / up / press onto
/// the same three and have a real [`Back`](UiInput::Back) besides. The
/// model never learns which.
///
/// [`Back`](UiInput::Back) leaves the current screen, where
/// [`Backward`](UiInput::Backward) only moves the cursor within it. A
/// board without a back button never sends it and reaches the same place
/// through the Back entry every level carries—drawn as the list's title
/// bar, which the cursor reaches by stepping like any other entry. A
/// board with a back button can also still use that entry, so the two
/// never need to be told apart downstream.
///
/// A board with a keyboard also sends its keys: [`Enter`](UiInput::Enter),
/// the keys that type, and its modifiers going down and up. What a key
/// types under the modifiers is for the interface that takes text to
/// decide. Screens without text entry ignore them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UiInput {
    Forward,
    Select,
    /// The select button came back up, after a [`Select`](UiInput::Select)
    /// that reached the interface. Only a board that tells a hold from a
    /// click needs it.
    Released,
    Backward,
    Back,
    Enter,
    /// A key that types `plain`, and `alt` under Alt where it has a
    /// second legend.
    Key {
        plain: char,
        alt: Option<char>,
    },
    Space,
    /// A modifier key went down, or up.
    Modifier {
        modifier: KeyModifier,
        down: bool,
    },
    /// The key pressed last is still held, and repeats.
    Repeat,
    /// Input was lost on its way: what is held is let go of, without what
    /// letting go would do.
    LetGo,
}

/// A keyboard's modifier keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyModifier {
    Shift,
    Alt,
}

/// One list in the tree.
///
/// A level is a wrapping list of the [`MenuItem`]s that report it from
/// [`MenuItem::level`]. Every level below the top opens from exactly one
/// entry in its parent, which is what lets Back return without a stack.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Top,
    Settings,
    Bluetooth,
    Gnss,
    Radio,
    Wifi,
    Battery,
}

impl Level {
    /// Every level, outermost first.
    pub const ALL: [Level; 7] = [
        Level::Top,
        Level::Settings,
        Level::Bluetooth,
        Level::Gnss,
        Level::Radio,
        Level::Wifi,
        Level::Battery,
    ];

    /// The entry in the parent level that opens this one. `None` for the
    /// top level, which nothing opens.
    pub const fn opened_by(self) -> Option<MenuItem> {
        match self {
            Level::Top => None,
            Level::Settings => Some(MenuItem::Settings),
            Level::Bluetooth => Some(MenuItem::Bluetooth),
            Level::Gnss => Some(MenuItem::Gnss),
            Level::Radio => Some(MenuItem::Radio),
            Level::Wifi => Some(MenuItem::Wifi),
            Level::Battery => Some(MenuItem::Battery),
        }
    }

    /// This level's own Back entry. `None` for the top level, which has
    /// nowhere to go back to.
    pub const fn back(self) -> Option<MenuItem> {
        match self {
            Level::Top => None,
            Level::Settings => Some(MenuItem::SettingsBack),
            Level::Bluetooth => Some(MenuItem::BluetoothBack),
            Level::Gnss => Some(MenuItem::GnssBack),
            Level::Radio => Some(MenuItem::RadioBack),
            Level::Wifi => Some(MenuItem::WifiBack),
            Level::Battery => Some(MenuItem::BatteryBack),
        }
    }
}

/// Which setting a [`EntryKind::Toggle`] entry flips.
///
/// The model never learns a toggle's value—that is device state the
/// firmware owns and the renderer is handed separately. All the model
/// does is say which one the user asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToggleId {
    Radio,
    Wifi,
    Bluetooth,
    Gnss,
    MotionWake,
    ShareLocation,
    Forwarding,
}

/// What an entry does when it is selected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryKind {
    /// Pick a stored WiFi network without accepting credentials.
    NetworkPicker,
    /// Has something to read. At the top level it reads in place, and
    /// Select does nothing or the one extra action the entry defines—
    /// home's check-in is the only one today. Below the top level it is
    /// an ordinary list row, and Select opens its [`Page::Detail`].
    Reading(Option<UiEffect>),
    /// Opens the named level.
    Submenu(Level),
    /// Flips a setting and stays put, so the new state is on the screen
    /// the user is already looking at.
    Toggle(ToggleId),
    /// Acts, returns home, and reports the outcome as a notice.
    Action(UiEffect),
    /// Acts only after a confirmation that defaults to Cancel.
    Destructive(UiEffect),
    /// Leaves this level for its parent.
    Back,
}

/// An entry in the menu.
///
/// The enum is the union across all display trackers; a board narrows it
/// with [`MenuItems`]. Declaration order is navigation order, and every
/// level's entries are contiguous so stepping stays an index walk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MenuItem {
    // ─── Top ───
    /// Home. Shows the time, the node hint, and whatever else is not
    /// nominal.
    Home,
    /// Where the GNSS receiver puts this device. Only on boards with one.
    Position,
    /// This device's own address, for another device to take down.
    Identity,
    /// Device settings and firmware information.
    Settings,

    // ─── Settings ───
    SettingsBack,
    /// The Bluetooth submenu.
    Bluetooth,
    /// The GNSS submenu.
    Gnss,
    /// The radio submenu.
    Radio,
    /// The WiFi radio and saved networks.
    Wifi,
    /// Live battery and fuel-gauge diagnostics.
    Battery,
    /// Wake a dark display for screen-up movement.
    MotionWake,
    /// The UMSH logo and this firmware's version.
    About,

    // ─── Bluetooth ───
    BluetoothBack,
    /// Turn the Bluetooth radio on and off.
    BluetoothToggle,
    /// Open a time-limited pairing window for a new companion.
    StartPairing,
    /// Forget every bonded companion. Confirmed before it runs.
    ClearBonds,

    // ─── GNSS ───
    GnssBack,
    /// Turn the GNSS receiver on and off.
    GnssToggle,
    /// Whether position goes out in what the device advertises. A
    /// separate decision from whether the device knows where it is.
    ShareLocation,

    // ─── Radio ───
    RadioBack,
    /// Enable or disable LoRa transmission and reception.
    RadioToggle,
    /// Whether other nodes' frames are relayed onward.
    Forwarding,
    /// Radio activity since boot: frame counts, power, duty cycle. A
    /// page, not an action.
    Stats,
    // ─── WiFi ───
    WifiBack,
    WifiToggle,
    WifiNetworks,
    // ─── Battery ───
    BatteryBack,
    BatteryCharge,
    BatteryCapacity,
    BatteryGauge,
}

impl MenuItem {
    /// Every item, in navigation order.
    pub const ALL: [MenuItem; 30] = [
        MenuItem::Home,
        MenuItem::Position,
        MenuItem::Identity,
        MenuItem::Settings,
        MenuItem::SettingsBack,
        MenuItem::Bluetooth,
        MenuItem::Gnss,
        MenuItem::Radio,
        MenuItem::Wifi,
        MenuItem::Battery,
        MenuItem::MotionWake,
        MenuItem::About,
        MenuItem::BluetoothBack,
        MenuItem::BluetoothToggle,
        MenuItem::StartPairing,
        MenuItem::ClearBonds,
        MenuItem::GnssBack,
        MenuItem::GnssToggle,
        MenuItem::ShareLocation,
        MenuItem::RadioBack,
        MenuItem::RadioToggle,
        MenuItem::Forwarding,
        MenuItem::Stats,
        MenuItem::WifiBack,
        MenuItem::WifiToggle,
        MenuItem::WifiNetworks,
        MenuItem::BatteryBack,
        MenuItem::BatteryCharge,
        MenuItem::BatteryCapacity,
        MenuItem::BatteryGauge,
    ];

    const fn bit(self) -> u32 {
        1 << self as u32
    }

    const fn index(self) -> usize {
        self as usize
    }

    /// Which list this entry belongs to.
    pub const fn level(self) -> Level {
        match self {
            MenuItem::Home | MenuItem::Position | MenuItem::Identity | MenuItem::Settings => {
                Level::Top
            }
            MenuItem::SettingsBack
            | MenuItem::Bluetooth
            | MenuItem::Gnss
            | MenuItem::Radio
            | MenuItem::Wifi
            | MenuItem::Battery
            | MenuItem::MotionWake
            | MenuItem::About => Level::Settings,
            MenuItem::BluetoothBack
            | MenuItem::BluetoothToggle
            | MenuItem::StartPairing
            | MenuItem::ClearBonds => Level::Bluetooth,
            MenuItem::GnssBack | MenuItem::GnssToggle | MenuItem::ShareLocation => Level::Gnss,
            MenuItem::RadioBack
            | MenuItem::RadioToggle
            | MenuItem::Forwarding
            | MenuItem::Stats => Level::Radio,
            MenuItem::WifiBack | MenuItem::WifiToggle | MenuItem::WifiNetworks => Level::Wifi,
            MenuItem::BatteryBack
            | MenuItem::BatteryCharge
            | MenuItem::BatteryCapacity
            | MenuItem::BatteryGauge => Level::Battery,
        }
    }

    /// What selecting this entry does.
    pub const fn kind(self) -> EntryKind {
        match self {
            // Home's Select is the device's frequent, non-destructive
            // action; the cost of firing it by accident is one frame of
            // airtime.
            MenuItem::Home => EntryKind::Reading(Some(UiEffect::CheckIn)),
            MenuItem::Position
            | MenuItem::Identity
            | MenuItem::Stats
            | MenuItem::About
            | MenuItem::BatteryCharge
            | MenuItem::BatteryCapacity
            | MenuItem::BatteryGauge => EntryKind::Reading(None),
            MenuItem::Settings => EntryKind::Submenu(Level::Settings),
            MenuItem::Bluetooth => EntryKind::Submenu(Level::Bluetooth),
            MenuItem::Gnss => EntryKind::Submenu(Level::Gnss),
            MenuItem::Radio => EntryKind::Submenu(Level::Radio),
            MenuItem::Wifi => EntryKind::Submenu(Level::Wifi),
            MenuItem::Battery => EntryKind::Submenu(Level::Battery),
            MenuItem::WifiNetworks => EntryKind::NetworkPicker,
            MenuItem::WifiToggle => EntryKind::Toggle(ToggleId::Wifi),
            MenuItem::SettingsBack
            | MenuItem::BluetoothBack
            | MenuItem::GnssBack
            | MenuItem::WifiBack
            | MenuItem::BatteryBack
            | MenuItem::RadioBack => EntryKind::Back,
            MenuItem::BluetoothToggle => EntryKind::Toggle(ToggleId::Bluetooth),
            MenuItem::GnssToggle => EntryKind::Toggle(ToggleId::Gnss),
            MenuItem::MotionWake => EntryKind::Toggle(ToggleId::MotionWake),
            MenuItem::ShareLocation => EntryKind::Toggle(ToggleId::ShareLocation),
            MenuItem::Forwarding => EntryKind::Toggle(ToggleId::Forwarding),
            MenuItem::RadioToggle => EntryKind::Toggle(ToggleId::Radio),
            MenuItem::StartPairing => EntryKind::Action(UiEffect::StartPairing),
            MenuItem::ClearBonds => EntryKind::Destructive(UiEffect::ClearBonds),
        }
    }

    /// Entries a board never has to ask for.
    ///
    /// Home has to exist or there is nowhere to return to, and a Back
    /// entry has to exist or a level the user entered has no exit—on a
    /// one-button board the entry *is* the way out.
    const fn always_enabled(self) -> bool {
        matches!(
            self,
            MenuItem::Home
                | MenuItem::SettingsBack
                | MenuItem::BluetoothBack
                | MenuItem::GnssBack
                | MenuItem::WifiBack
                | MenuItem::BatteryBack
                | MenuItem::RadioBack
        )
    }

    /// Whether highlighting this entry is already enough to read it.
    ///
    /// A property of the *level*, not of the entry. The top level is a
    /// set of pages the user walks between, so an entry there is the
    /// whole panel while the cursor is on it; every level below it is a
    /// list, where an entry is one row among its neighbors and reading it
    /// takes a Select. The top level is the exception, and this is the
    /// one place that says so.
    pub const fn reads_in_place(self) -> bool {
        matches!(self.level(), Level::Top)
    }

    /// Whether selecting this item opens a confirmation page rather than
    /// acting immediately.
    ///
    /// Destructive items confirm; everything else is either harmless or
    /// trivially reversible.
    pub const fn requires_confirmation(self) -> bool {
        matches!(self.kind(), EntryKind::Destructive(_))
    }

    /// What activating this item asks the firmware to do. Reading
    /// entries, submenus, and Back are inert—they move the user
    /// around rather than changing anything.
    pub const fn effect(self) -> Option<UiEffect> {
        match self.kind() {
            EntryKind::Action(effect) | EntryKind::Destructive(effect) => Some(effect),
            EntryKind::Reading(effect) => effect,
            EntryKind::Toggle(id) => Some(UiEffect::Toggle(id)),
            EntryKind::Submenu(_) | EntryKind::Back | EntryKind::NetworkPicker => None,
        }
    }
}

/// The set of menu items a board enables.
///
/// [`MenuItem::Home`] and every Back entry are always present
/// regardless of how the set was built.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MenuItems(u32);

impl MenuItems {
    /// Just the entries no board can do without.
    pub const fn new() -> Self {
        Self(
            MenuItem::Home.bit()
                | MenuItem::SettingsBack.bit()
                | MenuItem::BluetoothBack.bit()
                | MenuItem::GnssBack.bit()
                | MenuItem::WifiBack.bit()
                | MenuItem::BatteryBack.bit()
                | MenuItem::RadioBack.bit(),
        )
    }

    /// Every item this crate defines.
    pub const fn all() -> Self {
        let mut bits = 0u32;
        let mut i = 0;
        while i < MenuItem::ALL.len() {
            bits |= MenuItem::ALL[i].bit();
            i += 1;
        }
        Self(bits)
    }

    /// Enable one more item.
    pub const fn with(self, item: MenuItem) -> Self {
        Self(self.0 | item.bit())
    }

    /// Disable one item.
    ///
    /// The counterpart to [`with`](Self::with) for boards that start from
    /// [`all`](Self::all) and name what they cannot do, which is the
    /// shorter list on most hardware. Removing every entry of a level
    /// removes the way into it too—see
    /// [`level_is_empty`](Self::level_is_empty)—so a board need not
    /// also remember to disable the submenu that led there.
    pub const fn without(self, item: MenuItem) -> Self {
        Self(self.0 & !item.bit())
    }

    pub const fn contains(self, item: MenuItem) -> bool {
        item.always_enabled() || self.0 & item.bit() != 0
    }

    /// Number of enabled items across the whole tree. Always at least
    /// one.
    pub const fn len(self) -> u32 {
        self.0.count_ones()
    }

    pub const fn is_empty(self) -> bool {
        false
    }

    /// Whether a level has anything worth entering: any enabled entry
    /// that is not its own Back.
    ///
    /// A submenu whose entries are all disabled is not shown at all,
    /// rather than opening onto a list containing only Back.
    pub fn level_is_empty(self, level: Level) -> bool {
        !MenuItem::ALL
            .iter()
            .any(|&item| item.level() == level && !item.is_back() && self.reachable(item))
    }

    /// Whether an entry can be navigated to: enabled, and not a doorway
    /// into a level with nothing in it.
    fn reachable(self, item: MenuItem) -> bool {
        if !self.contains(item) {
            return false;
        }
        match item.kind() {
            EntryKind::Submenu(level) => !self.level_is_empty(level),
            _ => true,
        }
    }

    /// The enabled entries of one level, in navigation order.
    ///
    /// This is what a renderer draws a list from, so it and
    /// [`step`](Self::step) must agree about what is on screen.
    pub fn entries(self, level: Level) -> impl Iterator<Item = MenuItem> {
        MenuItem::ALL
            .into_iter()
            .filter(move |&item| item.level() == level && self.reachable(item))
    }

    /// The entry a freshly entered level should highlight: the first one
    /// after Back.
    ///
    /// Highlighting the exit of a screen the user just asked to enter
    /// would waste the press that got them there. A level with nothing
    /// but Back falls back to it, though [`level_is_empty`](Self::level_is_empty)
    /// means such a level is never entered.
    pub fn first_after_back(self, level: Level) -> MenuItem {
        MenuItem::ALL
            .iter()
            .copied()
            .find(|&item| item.level() == level && !item.is_back() && self.reachable(item))
            .or_else(|| level.back())
            .unwrap_or(MenuItem::Home)
    }

    /// Step `from` by `step` positions through the enabled items of its
    /// own level, wrapping. `step` is +1 for forward and -1 for
    /// backward.
    fn step(self, from: MenuItem, step: isize) -> MenuItem {
        let level = from.level();
        let n = MenuItem::ALL.len();
        let mut index = from.index();
        // At worst this visits every item once. Every level holds at
        // least one always-enabled entry—Home at the top, Back
        // below it—so it always terminates on something.
        for _ in 0..n {
            index = (index as isize + step).rem_euclid(n as isize) as usize;
            let candidate = MenuItem::ALL[index];
            if candidate.level() == level && self.reachable(candidate) {
                return candidate;
            }
        }
        from
    }
}

impl MenuItem {
    /// Whether this is a level's Back entry. A renderer draws that entry
    /// as the list's title bar rather than as one of its rows.
    pub const fn is_back(self) -> bool {
        matches!(self.kind(), EntryKind::Back)
    }
}

impl Default for MenuItems {
    fn default() -> Self {
        Self::new()
    }
}

/// The screen currently being shown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Page {
    /// `None` selects Back; names preserve intent if profiles change remotely.
    WifiNetworks {
        selected: Option<crate::wifi::NetworkName>,
    },
    /// The menu, with `.0` highlighted. The item's own
    /// [`level`](MenuItem::level) is the list being shown.
    Menu(MenuItem),
    /// The page a reading entry below the top level opens, taking the
    /// whole panel. The entry it was opened from is where any press
    /// returns to.
    Detail(MenuItem),
    /// A confirmation for a destructive `item`. `confirm_selected` is
    /// false while Cancel is the visible choice.
    Confirm {
        item: MenuItem,
        confirm_selected: bool,
    },
}

/// Something the firmware should do as a result of a selection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UiEffect {
    SelectWifiNetwork(crate::wifi::NetworkName),
    CheckIn,
    StartPairing,
    ClearBonds,
    /// Flip a setting. The firmware applies it and publishes the new
    /// value; the menu does not track it.
    Toggle(ToggleId),
}

/// A transient result message shown over the Home card.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UiNotice {
    NetworkUnavailable,
    CheckInRequested,
    PairingStarted,
    PairingUnavailable,
    BondsCleared,
    ClearFailed,
    /// A toggle the board could not carry out.
    ToggleUnavailable,
}

/// The menu state machine.
///
/// Pure logic: no clock, no I/O. The owning task feeds it resolved
/// gestures and renders whatever [`page`](Self::page) and
/// [`notice`](Self::notice) report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UiModel {
    items: MenuItems,
    page: Page,
    notice: Option<UiNotice>,
}

impl UiModel {
    pub const fn new(items: MenuItems) -> Self {
        Self {
            items,
            page: Page::Menu(MenuItem::Home),
            notice: None,
        }
    }

    pub const fn page(&self) -> Page {
        self.page
    }

    pub const fn notice(&self) -> Option<UiNotice> {
        self.notice
    }

    pub const fn items(&self) -> MenuItems {
        self.items
    }

    /// The list currently on screen.
    pub const fn level(&self) -> Level {
        match self.page {
            Page::WifiNetworks { .. } => Level::Wifi,
            Page::Menu(item) | Page::Detail(item) => item.level(),
            Page::Confirm { item, .. } => item.level(),
        }
    }

    /// Whether the model is showing its home page with nothing pending.
    ///
    /// The attention lapse uses this to skip a pointless redraw, so it
    /// must be false anywhere below the top level—a bistable panel
    /// that skips the refresh keeps showing a submenu the user walked
    /// away from.
    pub const fn is_home(&self) -> bool {
        matches!(self.page, Page::Menu(MenuItem::Home)) && self.notice.is_none()
    }

    /// Report a result and return to the Home card.
    pub fn set_notice(&mut self, notice: UiNotice) {
        self.page = Page::Menu(MenuItem::Home);
        self.notice = Some(notice);
    }

    pub fn clear_notice(&mut self) {
        self.notice = None;
    }

    /// Drop everything transient and return to the home page.
    ///
    /// Called when display attention lapses, so the next press always
    /// starts from a page whose meaning the user can see rather than
    /// from a confirmation they walked away from—or from a settings
    /// list three levels down.
    pub fn go_home(&mut self) {
        self.page = Page::Menu(MenuItem::Home);
        self.notice = None;
    }

    /// Apply one resolved gesture.
    ///
    /// A destructive confirmation defaults to Cancel; Forward and
    /// Backward both toggle its two choices, and Select activates the
    /// visible one.
    /// Leave `level` for the entry that opened it.
    ///
    /// The entry that opened a level is what the user is returning to, so
    /// the way back in is under the cursor rather than a list-length
    /// away. Leaving the top level—which nothing opened—goes home
    /// instead, so Back is never a press that does nothing.
    fn leave(&mut self, level: Level) {
        self.page = Page::Menu(level.opened_by().unwrap_or(MenuItem::Home));
    }

    pub fn apply(&mut self, input: UiInput) -> Option<UiEffect> {
        self.apply_with_wifi(input, &crate::wifi::WifiMenu::default())
    }

    /// A profile removed by another manager must never leave an invisible choice armed.
    pub fn refresh_wifi(&mut self, wifi: &crate::wifi::WifiMenu) {
        if let Page::WifiNetworks {
            selected: Some(name),
        } = self.page
            && !wifi.networks().any(|known| known == name)
        {
            self.page = Page::WifiNetworks { selected: None };
        }
    }

    pub fn apply_with_wifi(
        &mut self,
        input: UiInput,
        wifi: &crate::wifi::WifiMenu,
    ) -> Option<UiEffect> {
        self.notice = None;
        match (self.page, input) {
            // Nothing here takes text, or tells a hold from a click.
            (
                _,
                UiInput::Released
                | UiInput::Enter
                | UiInput::Key { .. }
                | UiInput::Space
                | UiInput::Modifier { .. }
                | UiInput::Repeat
                | UiInput::LetGo,
            ) => None,
            (Page::WifiNetworks { .. }, UiInput::Back)
            | (Page::WifiNetworks { selected: None }, UiInput::Select) => {
                self.page = Page::Menu(MenuItem::WifiNetworks);
                None
            }
            (
                Page::WifiNetworks {
                    selected: Some(name),
                },
                UiInput::Select,
            ) => {
                // Joining needs the station on: the toggle is one row up.
                if wifi.enabled && wifi.networks().any(|known| known == name) {
                    Some(UiEffect::SelectWifiNetwork(name))
                } else {
                    self.set_notice(UiNotice::NetworkUnavailable);
                    None
                }
            }
            (Page::WifiNetworks { selected }, UiInput::Forward | UiInput::Backward) => {
                let count = wifi.networks().count() + 1;
                let index = selected
                    .and_then(|name| wifi.networks().position(|known| known == name))
                    .map_or(0, |index| index + 1);
                let next = if input == UiInput::Forward {
                    (index + 1) % count
                } else {
                    (index + count - 1) % count
                };
                self.page = Page::WifiNetworks {
                    selected: next.checked_sub(1).and_then(|i| wifi.networks().nth(i)),
                };
                None
            }
            (Page::Menu(item), UiInput::Forward) => {
                self.page = Page::Menu(self.items.step(item, 1));
                None
            }
            (Page::Menu(item), UiInput::Backward) => {
                self.page = Page::Menu(self.items.step(item, -1));
                None
            }
            (Page::Menu(item), UiInput::Select) => match item.kind() {
                EntryKind::NetworkPicker => {
                    self.page = Page::WifiNetworks { selected: None };
                    None
                }
                // At the top level the entry is already the whole screen,
                // so it stays where it is and Select is free to carry its
                // action—home's check-in is the only one.
                EntryKind::Reading(effect) if item.reads_in_place() => effect,
                // Below the top the entry is one row of a list, so Select
                // is what opens it. Reaching a page by walking past it
                // would make walking the list a way of asking questions.
                EntryKind::Reading(_) => {
                    self.page = Page::Detail(item);
                    None
                }
                EntryKind::Submenu(level) => {
                    self.page = Page::Menu(self.items.first_after_back(level));
                    None
                }
                EntryKind::Back => {
                    self.leave(item.level());
                    None
                }
                // A toggle stays put: its whole result is a state the
                // user is looking at, and returning home would hide the
                // evidence that the press worked.
                EntryKind::Toggle(id) => Some(UiEffect::Toggle(id)),
                EntryKind::Action(effect) => {
                    self.page = Page::Menu(MenuItem::Home);
                    Some(effect)
                }
                EntryKind::Destructive(_) => {
                    self.page = Page::Confirm {
                        item,
                        confirm_selected: false,
                    };
                    None
                }
            },
            (Page::Menu(item), UiInput::Back) => {
                self.leave(item.level());
                None
            }
            // A reading page has nothing to walk and nothing to activate,
            // so any press dismisses it back onto the entry it was opened
            // from. A one-button board has no fourth gesture to reserve
            // for a page whose only remaining question is "done?".
            (Page::Detail(item), _) => {
                self.page = Page::Menu(item);
                None
            }
            // Backing out of a question is answering it with no, which
            // is the answer a confirmation defaults to anyway.
            (Page::Confirm { item, .. }, UiInput::Back) => {
                self.page = Page::Menu(item);
                None
            }
            (
                Page::Confirm {
                    item,
                    confirm_selected,
                },
                UiInput::Forward | UiInput::Backward,
            ) => {
                self.page = Page::Confirm {
                    item,
                    confirm_selected: !confirm_selected,
                };
                None
            }
            (
                Page::Confirm {
                    item,
                    confirm_selected: false,
                },
                UiInput::Select,
            ) => {
                self.page = Page::Menu(item);
                None
            }
            (
                Page::Confirm {
                    item,
                    confirm_selected: true,
                },
                UiInput::Select,
            ) => {
                self.page = Page::Menu(MenuItem::Home);
                item.effect()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wifi_picker_uses_exact_saved_names_and_survives_profile_changes() {
        use crate::wifi::{NetworkName, WifiMenu};
        let first = NetworkName::new(b"A long shared network name one").unwrap();
        let second = NetworkName::new(b"A long shared network name two").unwrap();
        let mut wifi = WifiMenu {
            enabled: true,
            networks: [Some(first), Some(second), None, None],
            ..Default::default()
        };
        let mut ui = full();
        walk_to(&mut ui, MenuItem::Settings);
        ui.apply(UiInput::Select);
        walk_to(&mut ui, MenuItem::Wifi);
        ui.apply(UiInput::Select);
        assert_eq!(
            ui.apply(UiInput::Select),
            Some(UiEffect::Toggle(ToggleId::Wifi))
        );
        walk_to(&mut ui, MenuItem::WifiNetworks);
        ui.apply_with_wifi(UiInput::Select, &wifi);
        assert_eq!(ui.page(), Page::WifiNetworks { selected: None });
        ui.apply_with_wifi(UiInput::Backward, &wifi);
        assert_eq!(
            ui.apply_with_wifi(UiInput::Select, &wifi),
            Some(UiEffect::SelectWifiNetwork(second))
        );
        wifi.networks.swap(0, 1);
        assert_eq!(
            ui.apply_with_wifi(UiInput::Select, &wifi),
            Some(UiEffect::SelectWifiNetwork(second))
        );
        // Off, there is no station to join with.
        wifi.enabled = false;
        assert_eq!(ui.apply_with_wifi(UiInput::Select, &wifi), None);
        assert_eq!(ui.notice(), Some(UiNotice::NetworkUnavailable));
        wifi.enabled = true;
        ui.page = Page::WifiNetworks {
            selected: Some(second),
        };
        wifi.networks[0] = None;
        assert_eq!(ui.apply_with_wifi(UiInput::Select, &wifi), None);
        assert_eq!(ui.notice(), Some(UiNotice::NetworkUnavailable));
        ui.page = Page::WifiNetworks {
            selected: Some(second),
        };
        ui.refresh_wifi(&wifi);
        assert_eq!(ui.page(), Page::WifiNetworks { selected: None });
        ui.apply_with_wifi(UiInput::Select, &wifi);
        assert_eq!(ui.page(), Page::Menu(MenuItem::WifiNetworks));
    }

    #[test]
    fn wifi_picker_empty_and_capability_absent_are_safe() {
        let mut ui = full();
        ui.page = Page::WifiNetworks { selected: None };
        for input in [UiInput::Forward, UiInput::Backward] {
            assert_eq!(ui.apply(input), None);
            assert_eq!(ui.page(), Page::WifiNetworks { selected: None });
        }
        ui.apply(UiInput::Select);
        assert_eq!(ui.page(), Page::Menu(MenuItem::WifiNetworks));
        let items = MenuItems::all()
            .without(MenuItem::WifiToggle)
            .without(MenuItem::WifiNetworks);
        assert!(
            !items
                .entries(Level::Settings)
                .any(|item| item == MenuItem::Wifi)
        );
    }

    fn full() -> UiModel {
        UiModel::new(MenuItems::all())
    }

    #[test]
    fn about_stays_open_until_navigation_or_normal_attention_lapse() {
        use crate::attention::{Attention, AttentionConfig, DisplayKind, Transition};
        use crate::boot::BootSplash;
        for kind in [DisplayKind::Emissive, DisplayKind::Persistent] {
            let mut boot = BootSplash::new();
            boot.shown(0);
            assert!(boot.poll(2_000));
            let mut ui = full();
            walk_to(&mut ui, MenuItem::Settings);
            ui.apply(UiInput::Select);
            walk_to(&mut ui, MenuItem::About);
            assert_eq!(ui.apply(UiInput::Select), None);
            assert_eq!(ui.page(), Page::Detail(MenuItem::About));
            assert!(!ui.is_home());
            let mut attention = Attention::new(
                kind,
                match kind {
                    DisplayKind::Emissive => AttentionConfig::EMISSIVE,
                    DisplayKind::Persistent => AttentionConfig::PERSISTENT,
                },
                2_000,
            );
            assert_eq!(attention.poll(3_000), None);
            assert_eq!(boot.next_deadline(), None);
            assert_eq!(ui.page(), Page::Detail(MenuItem::About));
            for input in [
                UiInput::Forward,
                UiInput::Backward,
                UiInput::Select,
                UiInput::Back,
            ] {
                let mut copy = ui;
                assert_eq!(copy.apply(input), None);
                assert_eq!(copy.page(), Page::Menu(MenuItem::About));
            }
            assert_eq!(attention.poll(32_000), Some(Transition::Lapsed));
            ui.go_home();
            assert!(ui.is_home());
            assert_eq!(attention.wake(33_000), Some(Transition::Woke));
            assert!(ui.is_home());
            assert!(!boot.is_active());
        }
    }

    /// Walk to `item` from wherever the model is, by Forward presses
    /// within one level. Panics rather than looping forever.
    fn walk_to(ui: &mut UiModel, item: MenuItem) {
        for _ in 0..MenuItem::ALL.len() + 1 {
            if ui.page() == Page::Menu(item) {
                return;
            }
            ui.apply(UiInput::Forward);
        }
        panic!("never reached {item:?}");
    }

    #[test]
    fn forward_and_backward_wrap_the_top_level() {
        let mut ui = full();
        ui.apply(UiInput::Forward);
        assert_eq!(ui.page(), Page::Menu(MenuItem::Position));
        ui.apply(UiInput::Forward);
        assert_eq!(ui.page(), Page::Menu(MenuItem::Identity));
        ui.apply(UiInput::Forward);
        assert_eq!(ui.page(), Page::Menu(MenuItem::Settings));
        ui.apply(UiInput::Forward);
        assert_eq!(ui.page(), Page::Menu(MenuItem::Home));
        ui.apply(UiInput::Backward);
        assert_eq!(ui.page(), Page::Menu(MenuItem::Settings));
    }

    /// A board without a receiver drops the Position card and the walk
    /// closes over the gap.
    #[test]
    fn position_is_a_card_only_where_the_board_enables_it() {
        assert!(!MenuItems::new().contains(MenuItem::Position));
        let mut ui = UiModel::new(MenuItems::all().without(MenuItem::Position));
        ui.apply(UiInput::Forward);
        assert_eq!(ui.page(), Page::Menu(MenuItem::Identity));
        ui.apply(UiInput::Backward);
        ui.apply(UiInput::Backward);
        assert_eq!(ui.page(), Page::Menu(MenuItem::Settings));
        assert!(MenuItems::all().entries(Level::Top).eq([
            MenuItem::Home,
            MenuItem::Position,
            MenuItem::Identity,
            MenuItem::Settings,
        ]));

        let mut ui = full();
        walk_to(&mut ui, MenuItem::Position);
        assert!(MenuItem::Position.reads_in_place());
        assert_eq!(ui.apply(UiInput::Select), None);
        assert_eq!(ui.page(), Page::Menu(MenuItem::Position));
    }

    #[test]
    fn navigation_never_leaves_the_current_level() {
        let mut ui = full();
        walk_to(&mut ui, MenuItem::Settings);
        ui.apply(UiInput::Select);
        // Every entry reachable by walking is a Settings entry.
        for _ in 0..8 {
            let Page::Menu(item) = ui.page() else {
                panic!("left the menu");
            };
            assert_eq!(item.level(), Level::Settings);
            ui.apply(UiInput::Forward);
        }
    }

    #[test]
    fn entering_a_submenu_highlights_the_entry_after_back() {
        let mut ui = full();
        walk_to(&mut ui, MenuItem::Settings);
        assert_eq!(ui.apply(UiInput::Select), None);
        assert_eq!(ui.page(), Page::Menu(MenuItem::Bluetooth));
        assert_eq!(ui.level(), Level::Settings);

        // One Previous reaches the way out.
        ui.apply(UiInput::Backward);
        assert_eq!(ui.page(), Page::Menu(MenuItem::SettingsBack));
    }

    #[test]
    fn back_returns_to_the_entry_that_opened_the_level() {
        let mut ui = full();
        walk_to(&mut ui, MenuItem::Settings);
        ui.apply(UiInput::Select);
        walk_to(&mut ui, MenuItem::Gnss);
        ui.apply(UiInput::Select);
        assert_eq!(ui.page(), Page::Menu(MenuItem::GnssToggle));

        walk_to(&mut ui, MenuItem::GnssBack);
        assert_eq!(ui.apply(UiInput::Select), None);
        assert_eq!(ui.page(), Page::Menu(MenuItem::Gnss));

        walk_to(&mut ui, MenuItem::SettingsBack);
        assert_eq!(ui.apply(UiInput::Select), None);
        assert_eq!(ui.page(), Page::Menu(MenuItem::Settings));
        assert_eq!(ui.level(), Level::Top);
    }

    /// A board with a back button reaches the same places without ever
    /// walking to the Back entry.
    #[test]
    fn a_back_press_leaves_the_level_from_any_entry() {
        let mut ui = full();
        walk_to(&mut ui, MenuItem::Settings);
        ui.apply(UiInput::Select);
        walk_to(&mut ui, MenuItem::Bluetooth);
        ui.apply(UiInput::Select);
        walk_to(&mut ui, MenuItem::ClearBonds);

        assert_eq!(ui.apply(UiInput::Back), None);
        assert_eq!(ui.page(), Page::Menu(MenuItem::Bluetooth));
        assert_eq!(ui.apply(UiInput::Back), None);
        assert_eq!(ui.page(), Page::Menu(MenuItem::Settings));
        assert_eq!(ui.level(), Level::Top);
    }

    /// Back at the top level is still a press that does something.
    #[test]
    fn a_back_press_at_the_top_goes_home() {
        let mut ui = full();
        walk_to(&mut ui, MenuItem::Identity);
        assert_eq!(ui.apply(UiInput::Back), None);
        assert_eq!(ui.page(), Page::Menu(MenuItem::Home));
        // And from home it is a no-op rather than a wrap into the tree.
        assert_eq!(ui.apply(UiInput::Back), None);
        assert_eq!(ui.page(), Page::Menu(MenuItem::Home));
    }

    #[test]
    fn a_back_press_answers_a_confirmation_with_no() {
        let mut ui = full();
        walk_to(&mut ui, MenuItem::Settings);
        ui.apply(UiInput::Select);
        walk_to(&mut ui, MenuItem::Bluetooth);
        ui.apply(UiInput::Select);
        walk_to(&mut ui, MenuItem::ClearBonds);
        ui.apply(UiInput::Select);
        // Even with the destructive choice under the cursor.
        ui.apply(UiInput::Forward);
        assert_eq!(
            ui.page(),
            Page::Confirm {
                item: MenuItem::ClearBonds,
                confirm_selected: true,
            }
        );
        assert_eq!(ui.apply(UiInput::Back), None);
        assert_eq!(ui.page(), Page::Menu(MenuItem::ClearBonds));
    }

    #[test]
    fn a_submenu_with_nothing_in_it_is_not_shown() {
        // A board with no GNSS and no bond storage: Bluetooth keeps its
        // pairing entry, GNSS has nothing at all.
        let items = MenuItems::new()
            .with(MenuItem::Settings)
            .with(MenuItem::Bluetooth)
            .with(MenuItem::StartPairing)
            .with(MenuItem::Gnss);
        assert!(items.level_is_empty(Level::Gnss));
        assert!(!items.level_is_empty(Level::Bluetooth));

        let mut ui = UiModel::new(items);
        walk_to(&mut ui, MenuItem::Settings);
        ui.apply(UiInput::Select);
        // Bluetooth is reachable, GNSS is skipped even though its own
        // entry was enabled.
        for _ in 0..6 {
            assert_ne!(ui.page(), Page::Menu(MenuItem::Gnss));
            ui.apply(UiInput::Forward);
        }
    }

    #[test]
    fn a_toggle_stays_on_its_entry() {
        let mut ui = full();
        walk_to(&mut ui, MenuItem::Settings);
        ui.apply(UiInput::Select);
        walk_to(&mut ui, MenuItem::Radio);
        ui.apply(UiInput::Select);
        assert_eq!(ui.page(), Page::Menu(MenuItem::RadioToggle));
        assert_eq!(
            ui.apply(UiInput::Select),
            Some(UiEffect::Toggle(ToggleId::Radio))
        );
        assert_eq!(ui.page(), Page::Menu(MenuItem::RadioToggle));
        walk_to(&mut ui, MenuItem::Forwarding);

        assert_eq!(
            ui.apply(UiInput::Select),
            Some(UiEffect::Toggle(ToggleId::Forwarding))
        );
        assert_eq!(ui.page(), Page::Menu(MenuItem::Forwarding));
    }

    #[test]
    fn navigation_skips_items_the_board_does_not_enable() {
        // A board with no bond storage to clear.
        let items = MenuItems::new()
            .with(MenuItem::Bluetooth)
            .with(MenuItem::BluetoothToggle)
            .with(MenuItem::StartPairing);
        let mut ui = UiModel::new(items);
        ui.page = Page::Menu(MenuItem::BluetoothToggle);
        ui.apply(UiInput::Forward);
        assert_eq!(ui.page(), Page::Menu(MenuItem::StartPairing));
        ui.apply(UiInput::Forward);
        assert_eq!(ui.page(), Page::Menu(MenuItem::BluetoothBack));
        ui.apply(UiInput::Backward);
        assert_eq!(ui.page(), Page::Menu(MenuItem::StartPairing));
    }

    #[test]
    fn home_only_menu_stays_put() {
        let mut ui = UiModel::new(MenuItems::new());
        ui.apply(UiInput::Forward);
        assert_eq!(ui.page(), Page::Menu(MenuItem::Home));
        assert_eq!(ui.apply(UiInput::Select), Some(UiEffect::CheckIn));
        assert_eq!(ui.page(), Page::Menu(MenuItem::Home));
    }

    #[test]
    fn safe_items_activate_and_return_home() {
        let mut ui = full();
        walk_to(&mut ui, MenuItem::Settings);
        ui.apply(UiInput::Select);
        walk_to(&mut ui, MenuItem::Bluetooth);
        ui.apply(UiInput::Select);
        walk_to(&mut ui, MenuItem::StartPairing);
        assert_eq!(ui.apply(UiInput::Select), Some(UiEffect::StartPairing));
        assert_eq!(ui.page(), Page::Menu(MenuItem::Home));
        assert_eq!(ui.level(), Level::Top);
    }

    #[test]
    fn top_level_reading_entries_stay_put_and_only_home_acts() {
        let mut ui = full();
        // Home carries the device's frequent, non-destructive action.
        assert_eq!(ui.apply(UiInput::Select), Some(UiEffect::CheckIn));
        assert_eq!(ui.page(), Page::Menu(MenuItem::Home));

        walk_to(&mut ui, MenuItem::Identity);
        assert_eq!(ui.apply(UiInput::Select), None);
        assert_eq!(ui.page(), Page::Menu(MenuItem::Identity));
    }

    /// Walk to Statistics, which lives two levels down.
    fn at_stats() -> UiModel {
        let mut ui = full();
        walk_to(&mut ui, MenuItem::Settings);
        ui.apply(UiInput::Select);
        walk_to(&mut ui, MenuItem::Radio);
        ui.apply(UiInput::Select);
        walk_to(&mut ui, MenuItem::Stats);
        ui
    }

    #[test]
    fn a_reading_entry_below_the_top_opens_a_page() {
        let mut ui = at_stats();
        // Walking onto it shows the Radio list, not the statistics.
        assert_eq!(ui.page(), Page::Menu(MenuItem::Stats));
        assert_eq!(ui.apply(UiInput::Select), None);
        assert_eq!(ui.page(), Page::Detail(MenuItem::Stats));
        assert_eq!(ui.level(), Level::Radio);
    }

    #[test]
    fn any_press_dismisses_a_reading_page() {
        for input in [
            UiInput::Forward,
            UiInput::Backward,
            UiInput::Select,
            UiInput::Back,
        ] {
            let mut ui = at_stats();
            ui.apply(UiInput::Select);
            assert_eq!(ui.page(), Page::Detail(MenuItem::Stats));
            // Back onto the entry it was opened from, not to the top of
            // the list and not home.
            assert_eq!(ui.apply(input), None, "{input:?}");
            assert_eq!(ui.page(), Page::Menu(MenuItem::Stats), "{input:?}");
        }
    }

    #[test]
    fn a_reading_page_is_never_home_and_a_lapse_unwinds_it() {
        let mut ui = at_stats();
        ui.apply(UiInput::Select);
        assert!(!ui.is_home());
        ui.go_home();
        assert_eq!(ui.page(), Page::Menu(MenuItem::Home));
        assert_eq!(ui.level(), Level::Top);
        assert!(ui.is_home());
    }

    /// Walk to Clear bonds, which lives two levels down.
    fn at_clear_bonds() -> UiModel {
        let mut ui = full();
        walk_to(&mut ui, MenuItem::Settings);
        ui.apply(UiInput::Select);
        walk_to(&mut ui, MenuItem::Bluetooth);
        ui.apply(UiInput::Select);
        walk_to(&mut ui, MenuItem::ClearBonds);
        ui
    }

    #[test]
    fn clear_defaults_to_cancel_and_requires_visible_confirmation() {
        let mut ui = at_clear_bonds();
        assert_eq!(ui.apply(UiInput::Select), None);
        assert_eq!(
            ui.page(),
            Page::Confirm {
                item: MenuItem::ClearBonds,
                confirm_selected: false,
            }
        );

        // Selecting the default choice cancels, returning to the item.
        assert_eq!(ui.apply(UiInput::Select), None);
        assert_eq!(ui.page(), Page::Menu(MenuItem::ClearBonds));

        // Re-enter, visibly choose Clear, then confirm it.
        ui.apply(UiInput::Select);
        ui.apply(UiInput::Forward);
        assert_eq!(
            ui.page(),
            Page::Confirm {
                item: MenuItem::ClearBonds,
                confirm_selected: true,
            }
        );
        assert_eq!(ui.apply(UiInput::Select), Some(UiEffect::ClearBonds));
        assert_eq!(ui.page(), Page::Menu(MenuItem::Home));
    }

    #[test]
    fn backward_also_toggles_the_confirmation() {
        let mut ui = at_clear_bonds();
        ui.apply(UiInput::Select);
        ui.apply(UiInput::Backward);
        assert_eq!(
            ui.page(),
            Page::Confirm {
                item: MenuItem::ClearBonds,
                confirm_selected: true,
            }
        );
    }

    #[test]
    fn notice_returns_home_and_clears_on_input() {
        let mut ui = full();
        walk_to(&mut ui, MenuItem::Settings);
        ui.set_notice(UiNotice::BondsCleared);
        assert_eq!(ui.page(), Page::Menu(MenuItem::Home));
        assert_eq!(ui.notice(), Some(UiNotice::BondsCleared));

        ui.apply(UiInput::Forward);
        assert_eq!(ui.notice(), None);
        assert_eq!(ui.page(), Page::Menu(MenuItem::Position));
    }

    #[test]
    fn go_home_unwinds_from_the_deepest_level() {
        let mut ui = at_clear_bonds();
        ui.apply(UiInput::Select);
        assert!(!ui.is_home());

        ui.go_home();
        assert_eq!(ui.page(), Page::Menu(MenuItem::Home));
        assert_eq!(ui.notice(), None);
        assert_eq!(ui.level(), Level::Top);
        assert!(ui.is_home());
    }

    #[test]
    fn a_submenu_is_never_home() {
        let mut ui = full();
        walk_to(&mut ui, MenuItem::Settings);
        ui.apply(UiInput::Select);
        assert!(!ui.is_home());
    }

    #[test]
    fn go_home_drops_a_stale_notice() {
        let mut ui = full();
        ui.set_notice(UiNotice::PairingStarted);
        assert!(!ui.is_home());
        ui.go_home();
        assert!(ui.is_home());
    }

    #[test]
    fn home_and_every_exit_are_always_enabled() {
        let bare = MenuItems::new();
        assert!(bare.contains(MenuItem::Home));
        for level in Level::ALL {
            if let Some(back) = level.back() {
                assert!(bare.contains(back), "{level:?} has no way out");
            }
        }
    }

    #[test]
    fn every_level_below_the_top_has_a_back_and_an_opener() {
        for level in Level::ALL {
            let has_back = MenuItem::ALL
                .iter()
                .any(|i| i.level() == level && i.is_back());
            assert_eq!(has_back, level != Level::Top, "{level:?}");
            assert_eq!(
                level.opened_by().is_some(),
                level != Level::Top,
                "{level:?}"
            );
            assert_eq!(level.back().is_some(), level != Level::Top, "{level:?}");
        }
    }

    #[test]
    fn a_levels_opener_and_back_agree_about_where_they_sit() {
        for level in Level::ALL {
            if let (Some(opener), Some(back)) = (level.opened_by(), level.back()) {
                // The opener lives in the parent; Back lives in the level
                // it leaves.
                assert_eq!(opener.kind(), EntryKind::Submenu(level));
                assert_eq!(back.level(), level);
            }
        }
    }

    #[test]
    fn every_item_is_listed_exactly_once() {
        for item in MenuItem::ALL {
            let count = MenuItem::ALL.iter().filter(|&&i| i == item).count();
            assert_eq!(count, 1, "{item:?}");
        }
        assert_eq!(MenuItems::all().len(), MenuItem::ALL.len() as u32);
    }

    #[test]
    fn each_levels_entries_are_contiguous() {
        // `step` walks the flat index, so a level whose entries are
        // interleaved with another's would wrap through the wrong list.
        for level in Level::ALL {
            let mut first = None;
            let mut offset = 0;
            for (position, item) in MenuItem::ALL.iter().enumerate() {
                if item.level() != level {
                    continue;
                }
                let start = *first.get_or_insert(position);
                assert_eq!(position, start + offset, "{level:?} is not contiguous");
                offset += 1;
            }
            assert!(first.is_some(), "{level:?} has no entries");
        }
    }
}
