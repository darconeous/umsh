//! The pages under Device, as the engine builds them: one builder each,
//! out of line, called from [`body`].

use crate::clock_settings::ClockPage;
use crate::model::State;
use crate::nav::{DevicePage, SetupPage};
use crate::view::Ui;
use crate::wifi_settings::WifiPage;

mod about;
mod add_group;
mod board;
mod clock;
mod display;
mod groups;
mod identity;
#[cfg(feature = "limits")]
mod limits;
mod radio;
mod setup;
mod wifi;

/// A stable name for `page` among the Device pages, for the screen's name:
/// what it shows, not what it holds (a card opening, a level being
/// adjusted), so that its scroll is kept through those.
pub(crate) fn page_id(page: &DevicePage) -> u32 {
    match page {
        DevicePage::Radio { .. } => 0,
        DevicePage::Identity { .. } => 1,
        DevicePage::Share { .. } => 2,
        DevicePage::Groups => 3,
        DevicePage::AddGroup { .. } => 4,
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
        DevicePage::Wifi { page } => match page {
            WifiPage::Main => 13,
            WifiPage::Sheet { .. } => 26,
            WifiPage::Password { .. } => 27,
            WifiPage::Other { .. } => 28,
        },
        DevicePage::Bluetooth { .. } => 14,
        DevicePage::Gnss => 15,
        DevicePage::Battery { .. } => 16,
        DevicePage::Sounds { .. } => 17,
        DevicePage::Display { .. } => 18,
        DevicePage::AutoLock => 19,
        DevicePage::Gamma { .. } => 20,
        DevicePage::Statistics => 21,
        DevicePage::About => 22,
        DevicePage::Credits => 23,
        DevicePage::RepeatDelay => 29,
        DevicePage::RepeatRate => 30,
        DevicePage::Limits => 31,
        DevicePage::Pin { .. } => 32,
        DevicePage::NewPin { first: None, .. } => 33,
        DevicePage::NewPin { first: Some(_), .. } => 34,
        DevicePage::Admins { .. } => 35,
        DevicePage::AddAdmin => 36,
        DevicePage::ChargeLimit => 37,
        DevicePage::BatteryAdvanced { .. } => 38,
        DevicePage::GaugeProfile { .. } => 39,
    }
}

/// The body of `page`.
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
        DevicePage::AddGroup { text } => add_group::add_group(state, ui, text),
        DevicePage::Keyboard { settings } => board::keyboard(state, ui, settings),
        DevicePage::RepeatDelay => board::repeat_delay(state, ui),
        DevicePage::RepeatRate => board::repeat_rate(state, ui),
        DevicePage::Groups => groups::view(state, ui),
        DevicePage::Display { .. } => display::display(state, ui),
        DevicePage::AutoLock => display::auto_lock(state, ui),
        DevicePage::Sounds { .. } => board::sounds(state, ui),
        DevicePage::Trackball => board::trackball(state, ui),
        DevicePage::Bluetooth { confirm } => board::bluetooth(state, ui, *confirm),
        DevicePage::Gnss => board::gnss(state, ui),
        DevicePage::Battery { confirm } => board::battery(state, ui, *confirm),
        DevicePage::ChargeLimit => board::charge_limit(state, ui),
        DevicePage::BatteryAdvanced { confirm } => board::battery_advanced(state, ui, *confirm),
        DevicePage::GaugeProfile { confirm } => board::gauge_profile(state, ui, *confirm),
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
        DevicePage::Wifi { page } => match page {
            WifiPage::Main => wifi::main(state, ui),
            WifiPage::Sheet { ssid, confirm } => wifi::sheet(state, ui, ssid, *confirm),
            WifiPage::Password {
                ssid, change, text, ..
            } => wifi::password(state, ui, ssid, *change, text),
            WifiPage::Other { .. } => wifi::other(state, ui, page),
        },
        #[cfg(feature = "limits")]
        DevicePage::Limits => limits::limits(state, ui),
        #[cfg(feature = "limits")]
        DevicePage::Pin { pin, then, note } => limits::pin(state, ui, pin, *then, *note),
        #[cfg(feature = "limits")]
        DevicePage::NewPin {
            pin, first, note, ..
        } => limits::new_pin(state, ui, pin, first.is_some(), *note),
        #[cfg(feature = "limits")]
        DevicePage::Admins { confirm } => limits::admins(state, ui, *confirm),
        #[cfg(feature = "limits")]
        DevicePage::AddAdmin => limits::add_admin(state, ui),
        // A build without limits has nothing that opens them.
        #[cfg(not(feature = "limits"))]
        DevicePage::Limits
        | DevicePage::Pin { .. }
        | DevicePage::NewPin { .. }
        | DevicePage::Admins { .. }
        | DevicePage::AddAdmin => {}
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
