//! The pages under Device, as the engine builds them: one builder each,
//! out of line, called from [`body`].

use crate::clock_settings::ClockPage;
use crate::model::State;
use crate::nav::{DevicePage, SetupPage};
use crate::view::Ui;

mod about;
mod add_channel;
mod board;
mod channels;
mod clock;
mod display;
mod identity;
mod radio;
mod setup;

/// Whether the engine builds `page`: the pages ported so far.
pub(crate) fn ported(page: &DevicePage) -> bool {
    matches!(
        page,
        DevicePage::Radio { .. }
            | DevicePage::Identity { .. }
            | DevicePage::Share { .. }
            | DevicePage::Lora { .. }
            | DevicePage::LoraChoice { .. }
            | DevicePage::Profiles
            | DevicePage::Frequency { .. }
            | DevicePage::TransmitPower { .. }
            | DevicePage::AddChannel { .. }
            | DevicePage::Keyboard { .. }
            | DevicePage::Channels
            | DevicePage::Display { .. }
            | DevicePage::AutoLock
            | DevicePage::Sounds { .. }
            | DevicePage::Trackball
            | DevicePage::Bluetooth { .. }
            | DevicePage::Gnss
            | DevicePage::Battery
            | DevicePage::Statistics
            | DevicePage::About
            | DevicePage::Credits
            | DevicePage::Gamma { .. }
            | DevicePage::Clock { .. }
    )
}

/// A stable name for `page` among the Device pages, for the screen's name:
/// what it shows, not what it holds (a card opening, a level being
/// adjusted), so that its scroll is kept through those.
pub(crate) fn page_id(page: &DevicePage) -> u32 {
    match page {
        DevicePage::Radio { .. } => 0,
        DevicePage::Identity { .. } => 1,
        DevicePage::Share { .. } => 2,
        DevicePage::Channels => 3,
        DevicePage::AddChannel { .. } => 4,
        DevicePage::Lora { .. } => 5,
        DevicePage::Profiles => 6,
        DevicePage::Frequency { .. } => 7,
        DevicePage::LoraChoice { .. } => 8,
        DevicePage::Keyboard { .. } => 9,
        DevicePage::Trackball => 10,
        DevicePage::TransmitPower { .. } => 11,
        DevicePage::Clock { page } => match page {
            ClockPage::Main => 12,
            ClockPage::SetTime { .. } => 24,
            ClockPage::Zones { .. } => 25,
        },
        DevicePage::Wifi { .. } => 13,
        DevicePage::Bluetooth { .. } => 14,
        DevicePage::Gnss => 15,
        DevicePage::Battery => 16,
        DevicePage::Sounds { .. } => 17,
        DevicePage::Display { .. } => 18,
        DevicePage::AutoLock => 19,
        DevicePage::Gamma { .. } => 20,
        DevicePage::Statistics => 21,
        DevicePage::About => 22,
        DevicePage::Credits => 23,
    }
}

/// The body of `page`, one of those [`ported`].
pub(crate) fn body(state: &State, ui: &mut Ui, page: &DevicePage) {
    match page {
        DevicePage::Radio { settings } => radio::radio(state, ui, settings),
        DevicePage::Identity { name } => identity::identity(state, ui, name),
        DevicePage::Share { what } => identity::share(state, ui, *what),
        DevicePage::Lora { settings } => radio::lora(state, ui, settings),
        DevicePage::LoraChoice { choice } => radio::lora_choice(state, ui, *choice),
        DevicePage::Profiles => radio::profiles(state, ui, "Profile"),
        DevicePage::Frequency { text } => radio::frequency(state, ui, text),
        DevicePage::TransmitPower { text } => radio::transmit_power(state, ui, text),
        DevicePage::AddChannel { text } => add_channel::add_channel(state, ui, text),
        DevicePage::Keyboard { settings } => board::keyboard(state, ui, settings),
        DevicePage::Channels => channels::view(state, ui),
        DevicePage::Display { .. } => display::display(state, ui),
        DevicePage::AutoLock => display::auto_lock(state, ui),
        DevicePage::Sounds { .. } => board::sounds(state, ui),
        DevicePage::Trackball => board::trackball(state, ui),
        DevicePage::Bluetooth { confirm } => board::bluetooth(state, ui, *confirm),
        DevicePage::Gnss => board::gnss(state, ui),
        DevicePage::Battery => board::battery(state, ui),
        DevicePage::Statistics => board::statistics(state, ui),
        DevicePage::About => about::about(state, ui),
        DevicePage::Credits => about::credits(state, ui),
        DevicePage::Gamma { test } => display::gamma(state, ui, *test),
        DevicePage::Clock { page } => match page {
            ClockPage::Main => clock::main(state, ui),
            ClockPage::SetTime { parts, editing, .. } => {
                clock::set_time(state, ui, parts, *editing)
            }
            ClockPage::Zones { find } => clock::zones(state, ui, find, "Time zone"),
        },
        _ => {}
    }
}

/// A stable name for `page` among the first-run pages, for the screen's
/// name: which page it is, not what has been typed into it.
pub(crate) fn setup_page_id(page: &SetupPage) -> u32 {
    match page {
        SetupPage::Name { .. } => 0,
        SetupPage::Profile => 1,
        SetupPage::Zone { .. } => 2,
        SetupPage::Done => 3,
    }
}

/// The body of the first-run page `page`.
pub(crate) fn setup_body(state: &State, ui: &mut Ui, page: &SetupPage) {
    match page {
        SetupPage::Name { text } => setup::name(state, ui, text),
        SetupPage::Profile => radio::profiles(state, ui, "Radio profile"),
        SetupPage::Done => setup::done(state, ui),
        SetupPage::Zone { find } => clock::zones(state, ui, find, "Time zone"),
    }
}
