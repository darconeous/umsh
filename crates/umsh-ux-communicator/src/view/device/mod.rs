//! The pages under Device, as the engine builds them: one builder each,
//! out of line, called from [`body`].

use crate::model::State;
use crate::nav::DevicePage;
use crate::view::Ui;

mod about;
mod board;
mod channels;
mod display;

/// Whether the engine builds `page`: the pages ported so far.
pub(crate) fn ported(page: &DevicePage) -> bool {
    matches!(
        page,
        DevicePage::Channels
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
        DevicePage::Clock { .. } => 12,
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
        _ => {}
    }
}
