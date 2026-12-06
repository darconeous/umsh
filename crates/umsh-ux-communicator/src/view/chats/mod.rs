//! The Chats screen: the rail, and beside it the list the rail's focus
//! shows (Chats, or Find in its place while open; Peers; Device), with a
//! chat's menu, the Peers list's card or menu, or a Device confirmation
//! over them.

use umsh_embedded_gui::prelude::*;

use crate::model::{Section, State};
use crate::nav::{Screen, keys};
use crate::view::Ui;

mod device;
mod find;
mod peers;
mod rail;
mod recent;
pub(crate) mod requests;

/// What shows beside the rail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Shown {
    Chats = 0,
    Find = 1,
    Peers = 2,
    Device = 3,
    Map = 4,
}

/// The list beside the rail: the section the rail's focus is on, as it
/// turns along it, else the section entered; Find in the Chats list's place
/// while it is open.
fn shown(state: &State) -> Shown {
    let Screen::Chats { focus, find, .. } = state.screen() else {
        return Shown::Chats;
    };
    match focus
        .current()
        .and_then(keys::section)
        .unwrap_or(state.section)
    {
        Section::Chats if find.is_some() => Shown::Find,
        Section::Chats => Shown::Chats,
        Section::Peers => Shown::Peers,
        Section::Map => Shown::Map,
        Section::Device => Shown::Device,
    }
}

/// `act`, done on a row of `section`'s list, entering `section` first: a
/// touch reaches the rows of a list the rail's focus only previews, and
/// what the row opens or asks must stay shown once focus leaves the rail.
fn in_section<R>(
    section: Section,
    act: impl Fn(&mut State) -> R + Copy + 'static,
) -> impl Fn(&mut State) -> R + Copy + 'static {
    move |s| {
        s.enter_list(section);
        act(s)
    }
}

/// The screen's instance: the list shown, so that each keeps its own scroll
/// and a switch from one to another cuts.
pub(crate) fn list_id(state: &State) -> u32 {
    shown(state) as u32
}

/// The screen's body: the rail and the list beside it, and over them the
/// menu or confirmation open over that list.
#[inline(never)]
pub(crate) fn view(state: &State, ui: &mut Ui) {
    let Screen::Chats {
        find,
        confirm,
        menu,
        peers_menu,
        ..
    } = state.screen()
    else {
        return;
    };
    let m = state.metrics();
    let shown = shown(state);
    let section = match shown {
        Shown::Chats | Shown::Find => Section::Chats,
        Shown::Peers => Section::Peers,
        Shown::Map => Section::Map,
        Shown::Device => Section::Device,
    };
    ui.row(|ui| {
        rail::view(state, ui, section);
        ui.stack(|ui| match (shown, find) {
            (Shown::Find, Some(text)) => find::view(state, ui, text),
            (Shown::Peers, _) => peers::view(state, ui),
            (Shown::Device, _) => device::view(state, ui),
            // The map is a screen of its own; beside the rail, its overview.
            (Shown::Map, _) => crate::view::map::preview(state, ui),
            _ => recent::view(state, ui, *menu),
        })
        .align_children(Alignment::TOP)
        .width(m.beside_rail())
        .fill_height();
    })
    .fill_width()
    .fill_height();
    match (shown, *menu, *confirm, *peers_menu) {
        (Shown::Chats, Some(menu), _, _) => recent::menu(state, ui, menu),
        (Shown::Peers, _, _, Some(open)) => peers::menu(state, ui, open),
        (Shown::Device, _, Some(confirm), _) => device::confirmation(state, ui, confirm),
        _ => {}
    }
}
