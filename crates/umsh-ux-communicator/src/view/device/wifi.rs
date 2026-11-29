//! Device › Wi-Fi: the switch; while on, the network in use, the other
//! saved networks, what the last scan heard, Other network, and Scan
//! again. A network's sheet, a password, and Other network open from it.
//! Backspace goes back.

use heapless::{String, Vec};
use umsh_embedded_gui::prelude::*;

use crate::model::{
    MAX_NEARBY_NETWORKS, MAX_SAVED_NETWORKS, State, WifiReading, WifiStatus, wifi_bars,
};
use crate::nav::keys;
use crate::view::form::{field, label, submit};
use crate::view::header::titled;
use crate::view::setting::{
    End, Frame, ROW, Row, Value, card, chevron, choice, choices, framed, page, readout, titled_page,
};
use crate::view::{Node, Ui, icon, line, spinner};
use crate::wifi_settings::{OTHER_SECURITY, PasswordText, WifiPage, ssid_text};
use crate::{font, theme};

/// The network in use: its name over what it is doing.
const CURRENT: u32 = 50;
/// A section's label, and a field's.
const LABEL: u32 = 26;
/// A section's label from the screen's edge, and from the row above.
const INSET: u32 = 12;
const LABEL_TOP: u32 = 6;
const CARET: u32 = 3;
/// Forget's confirmation, and the security choices.
const CARD_WIDTH: u32 = 220;
/// Row heights the main page's list remembers once a row is dropped.
const REMEMBERED: u16 = 8;

/// The status line of the network in use, and its color.
fn status(reading: &WifiReading) -> (&'static str, Rgb565) {
    let color = match reading.status {
        WifiStatus::Connected => theme::GREEN,
        WifiStatus::WrongPassword | WifiStatus::Refused => theme::RED,
        WifiStatus::NotInRange => theme::AMBER,
        WifiStatus::Joining | WifiStatus::GettingAddress => theme::TEXT_SECONDARY,
    };
    (reading.status.label(), color)
}

/// One row of the main page.
#[derive(Clone, Copy)]
enum Entry {
    Switch,
    /// The network in use.
    Current,
    /// The device's IP address on it.
    Address,
    /// Searching or Disconnected, with no network in use.
    Idle,
    SavedLabel,
    /// The saved network at this place in the reading.
    Saved(u8),
    NearbyLabel,
    /// The nearby network at this place in the reading.
    Nearby(u8),
    Other,
    Scan,
    IpMulticast,
}

impl Entry {
    fn key(self) -> FocusKey {
        match self {
            Self::Switch => keys::WIFI_ENABLED,
            Self::Current => keys::WIFI_CURRENT,
            Self::Address => keys::WIFI_ADDRESS,
            Self::Idle => keys::WIFI_IDLE,
            Self::SavedLabel => keys::WIFI_SAVED_LABEL,
            Self::Saved(i) => keys::wifi_saved(usize::from(i)),
            Self::NearbyLabel => keys::WIFI_NEARBY_LABEL,
            Self::Nearby(i) => keys::wifi_nearby(usize::from(i)),
            Self::Other => keys::WIFI_OTHER,
            Self::Scan => keys::WIFI_SCAN,
            Self::IpMulticast => keys::WIFI_IP_MULTICAST,
        }
    }
}

/// The switch, the network in use and its address or the idle line, two
/// labels, every network, Other network, Scan again, and IP multicast.
const ENTRIES: usize = 9 + MAX_SAVED_NETWORKS + MAX_NEARBY_NETWORKS;

/// The main page's rows, as `reading` has them.
fn entries(reading: &WifiReading) -> Vec<Entry, ENTRIES> {
    let mut entries = Vec::new();
    _ = entries.push(Entry::Switch);
    if reading.enabled == Some(true) {
        let in_use = !reading.current.is_empty();
        _ = entries.push(if in_use { Entry::Current } else { Entry::Idle });
        if in_use && reading.address.is_some() {
            _ = entries.push(Entry::Address);
        }
        // The other saved networks, by their place in the reading.
        let mut labeled = false;
        for (i, network) in reading.saved.iter().enumerate() {
            if network.ssid == reading.current {
                continue;
            }
            if !labeled {
                _ = entries.push(Entry::SavedLabel);
                labeled = true;
            }
            _ = entries.push(Entry::Saved(i as u8));
        }
        _ = entries.push(Entry::NearbyLabel);
        for i in 0..reading.nearby.len() {
            _ = entries.push(Entry::Nearby(i as u8));
        }
        _ = entries.push(Entry::Other);
        _ = entries.push(Entry::Scan);
    }
    if reading.ip_multicast.is_some() {
        _ = entries.push(Entry::IpMulticast);
    }
    entries
}

/// The switch; while on, the network in use and its address, the saved
/// and nearby networks, Other network, and Scan again; and IP multicast,
/// where the device has it. One list, built only where it shows: the rows
/// are of three heights, and there may be more than the frame holds.
#[inline(never)]
pub(super) fn main(state: &State, ui: &mut Ui) {
    let m = state.metrics();
    let entries = entries(&state.wifi);
    let phase = state.spinner_phase();
    page(ui, m, "Wi-Fi", State::back, |ui| {
        ui.list(
            entries.len(),
            Extent::Natural {
                estimate: ROW,
                remember: REMEMBERED,
            },
            |i| entries[i].key(),
            |ui, i, key| entry(state, ui, entries[i], key, phase),
        );
    });
}

/// The main page's row `entry`, under `key`; a spinner in it steps at
/// `phase`.
#[inline(never)]
fn entry(state: &State, ui: &mut Ui, entry: Entry, key: FocusKey, phase: u8) {
    let m = state.metrics();
    let reading = &state.wifi;
    match entry {
        Entry::Switch => {
            Row::new("Wi-Fi", key)
                .end(End::Switch(reading.enabled == Some(true)))
                .show(ui, m)
                .on_press(State::toggle_wifi);
        }
        Entry::Current => current_row(state, ui),
        Entry::Address => {
            let mut address: String<16> = String::new();
            if let Some([a, b, c, d]) = reading.address {
                _ = core::fmt::write(&mut address, format_args!("{a}.{b}.{c}.{d}"));
            }
            readout(ui, m, "IP address", Value::of(&address));
        }
        Entry::Idle if reading.searching => state_line(ui, m, "Searching", Some(phase)),
        Entry::Idle => state_line(ui, m, "Disconnected", None),
        Entry::SavedLabel => section(ui, m, "Saved", None),
        Entry::NearbyLabel => section(ui, m, "Nearby", reading.scanning.then_some(phase)),
        Entry::Saved(i) => {
            let i = usize::from(i);
            if let Some(network) = reading.saved.get(i) {
                let name = ssid_text(&network.ssid);
                let bars = network.rssi.map(wifi_bars);
                network_row(ui, m, key, &name, bars, None)
                    .on_press(move |s: &mut State| s.open_saved_wifi(i));
            }
        }
        Entry::Nearby(i) => {
            let i = usize::from(i);
            if let Some(network) = reading.nearby.get(i) {
                let name = ssid_text(&network.ssid);
                let bars = Some(wifi_bars(network.rssi));
                let secured = network.security.takes_password();
                network_row(ui, m, key, &name, bars, Some(secured))
                    .on_press(move |s: &mut State| s.join_nearby_wifi(i));
            }
        }
        Entry::Other => {
            Row::new("Other network", key)
                .end(End::Chevron)
                .show(ui, m)
                .on_press(State::open_other_wifi);
        }
        Entry::Scan => {
            Row::new("Scan again", key)
                .show(ui, m)
                .on_press(State::scan_wifi);
        }
        Entry::IpMulticast => {
            Row::new("IP multicast", key)
                .end(End::Switch(reading.ip_multicast == Some(true)))
                .show(ui, m)
                .on_press(State::toggle_ip_multicast);
        }
    }
}

/// A fan of `bars` lit arcs in `lit`, over the whole fan in the dim.
fn fan(ui: &mut Ui, bars: u8, lit: Rgb565) {
    let arcs = match bars {
        0 | 1 => &icon::FAN_1,
        2 => &icon::FAN_2,
        _ => &icon::FAN,
    };
    ui.stack(|ui| {
        ui.mask(&icon::FAN).color(theme::LEVEL_OFF);
        ui.mask(arcs).color(lit);
    })
    .align_children(Alignment::CENTER);
}

/// A saved or nearby network called `name`, then a padlock when it is
/// nearby and `secured` says it takes a password, and its signal of `bars`;
/// a saved one has a chevron. A saved one not heard is dim and has no
/// signal. What pressing it does is the caller's.
fn network_row<'u>(
    ui: &'u mut Ui,
    m: &'static crate::board::Metrics,
    key: FocusKey,
    name: &str,
    bars: Option<u8>,
    secured: Option<bool>,
) -> Node<'u, kind::Button> {
    let color = if bars.is_some() {
        theme::TEXT
    } else {
        theme::TEXT_TERTIARY
    };
    framed(
        ui,
        key,
        Frame::new(ROW),
        |ui, focused| {
            let face = if focused { &font::BOLD } else { &font::REGULAR };
            ui.row(|ui| {
                line(ui, name, face, m.body, color);
                ui.spacer();
                if secured == Some(true) {
                    ui.mask(&icon::LOCK_SMALL).color(theme::TEXT_SECONDARY);
                }
                if let Some(bars) = bars {
                    fan(ui, bars, theme::TEXT);
                }
                if secured.is_none() {
                    chevron(ui);
                }
            })
            .gap(8)
            .align_children(Align::Center)
            .fill_width();
        },
        |_| {},
    )
}

/// The network in use: its fan, its name, and what it is doing. It opens
/// its sheet.
fn current_row(state: &State, ui: &mut Ui) {
    let m = state.metrics();
    let reading = &state.wifi;
    let name = ssid_text(&reading.current);
    let (said, color) = status(reading);
    // Joined, the fan is lit as any other; otherwise in what it says.
    let lit = if color == theme::GREEN {
        theme::TEXT
    } else {
        color
    };
    let bars = reading.rssi.map_or(3, wifi_bars);
    framed(
        ui,
        keys::WIFI_CURRENT,
        Frame::new(CURRENT),
        |ui, _| {
            ui.row(|ui| {
                fan(ui, bars, lit);
                ui.column(|ui| {
                    line(ui, name.as_str(), &font::BOLD, m.body, theme::TEXT);
                    ui.text_static(said)
                        .font(&font::SEMIBOLD, m.small)
                        .color(color)
                        .lines(1);
                })
                .gap(1)
                .align_children(Align::Start);
                ui.spacer();
                chevron(ui);
            })
            .gap(10)
            .align_children(Align::Center)
            .fill_width();
        },
        |_| {},
    )
    .on_press(State::open_current_wifi);
}

/// What the station does with no network in use, with a spinner at
/// `phase` while it looks.
fn state_line(ui: &mut Ui, m: &crate::board::Metrics, text: &'static str, phase: Option<u8>) {
    ui.row(|ui| {
        ui.text_static(text)
            .font(&font::SEMIBOLD, m.body)
            .color(theme::TEXT_SECONDARY)
            .lines(1);
        if let Some(phase) = phase {
            spinner(ui, phase);
        }
        ui.spacer();
    })
    .gap(10)
    .align_children(Align::Center)
    .pad_left(INSET)
    .fill_width()
    .height(ROW);
}

/// A section's label, with a spinner at `phase` while it fills.
fn section(ui: &mut Ui, m: &crate::board::Metrics, text: &'static str, phase: Option<u8>) {
    ui.row(|ui| {
        ui.text_static(text)
            .font(&font::BOLD, m.small)
            .color(theme::TEXT_SECONDARY)
            .lines(1);
        if let Some(phase) = phase {
            spinner(ui, phase);
        }
        ui.spacer();
    })
    .gap(8)
    .align_children(Align::Center)
    .pad_left(INSET)
    .pad_top(LABEL_TOP)
    .fill_width()
    .height(LABEL);
}

/// The header of a page about a network called `name`, saying `about` in
/// `color` after it where there is something to say.
fn header(ui: &mut Ui, m: &'static crate::board::Metrics, name: &str, about: &str, color: Rgb565) {
    titled(ui, m, name, theme::TEXT, None, State::back, |ui| {
        if !about.is_empty() {
            line(ui, about, &font::MEDIUM, m.small, color);
        }
    });
}

/// One row of a network's sheet.
#[derive(Clone, Copy)]
enum SheetEntry {
    ChangePassword,
    /// Join, or Disconnect from the network in use.
    Act,
    AutoJoin,
    Signal,
    Address,
    Channel,
    Security,
    Forget,
}

impl SheetEntry {
    fn key(self) -> FocusKey {
        match self {
            Self::ChangePassword => keys::WIFI_CHANGE_PASSWORD,
            Self::Act => keys::WIFI_ACT,
            Self::AutoJoin => keys::WIFI_AUTO_JOIN,
            Self::Signal => keys::wifi_readout(0),
            Self::Address => keys::wifi_readout(1),
            Self::Channel => keys::wifi_readout(2),
            Self::Security => keys::wifi_readout(3),
            Self::Forget => keys::WIFI_FORGET,
        }
    }
}

/// Every row a sheet can have, each once.
const SHEET_ROWS: usize = 8;

/// A network's sheet: Join or Disconnect, Join automatically, Change
/// password, what is known of it, and Forget; while `confirm`, Forget
/// asked again over it.
#[inline(never)]
pub(super) fn sheet(state: &State, ui: &mut Ui, ssid: &[u8], confirm: bool) {
    let m = state.metrics();
    let reading = &state.wifi;
    let name = ssid_text(ssid);
    let in_use = reading.current == ssid;
    let saved = reading.saved(ssid).cloned().unwrap_or_default();
    let (about, color) = if in_use {
        status(reading)
    } else {
        ("Saved", theme::TEXT_TERTIARY)
    };
    let failing = in_use && reading.status == WifiStatus::WrongPassword;
    let mut signal: String<16> = String::new();
    let mut address: String<16> = String::new();
    let mut channel: String<8> = String::new();
    if in_use {
        if let Some(rssi) = reading.rssi {
            _ = core::fmt::write(&mut signal, format_args!("{rssi} dBm"));
        }
        if let Some([a, b, c, d]) = reading.address {
            _ = core::fmt::write(&mut address, format_args!("{a}.{b}.{c}.{d}"));
        }
        if let Some(number) = reading.channel {
            _ = core::fmt::write(&mut channel, format_args!("{number}"));
        }
    }
    let takes_password = saved.security.takes_password();
    let mut entries: Vec<SheetEntry, SHEET_ROWS> = Vec::new();
    // Change password leads while the password is what is wrong.
    if failing && takes_password {
        _ = entries.push(SheetEntry::ChangePassword);
    }
    _ = entries.push(SheetEntry::Act);
    _ = entries.push(SheetEntry::AutoJoin);
    if !failing && takes_password {
        _ = entries.push(SheetEntry::ChangePassword);
    }
    for (entry, unknown) in [
        (SheetEntry::Signal, signal.is_empty()),
        (SheetEntry::Address, address.is_empty()),
        (SheetEntry::Channel, channel.is_empty()),
    ] {
        if !unknown {
            _ = entries.push(entry);
        }
    }
    _ = entries.push(SheetEntry::Security);
    _ = entries.push(SheetEntry::Forget);
    titled_page(
        ui,
        |ui| header(ui, m, &name, about, color),
        State::back,
        ROW,
        |ui| {
            choices(
                ui,
                entries.len(),
                |i| entries[i].key(),
                |ui, i, key| match entries[i] {
                    SheetEntry::ChangePassword => {
                        Row::new("Change password", key)
                            .end(End::Chevron)
                            .show(ui, m)
                            .on_press(State::open_wifi_change_password);
                    }
                    SheetEntry::Act => {
                        Row::new(if in_use { "Disconnect" } else { "Join" }, key)
                            .show(ui, m)
                            .on_press(State::wifi_sheet_act);
                    }
                    SheetEntry::AutoJoin => {
                        Row::new("Join automatically", key)
                            .end(End::Switch(saved.auto_join))
                            .show(ui, m)
                            .on_press(State::toggle_wifi_auto_join);
                    }
                    SheetEntry::Forget => {
                        Row::new("Forget", key)
                            .danger()
                            .show(ui, m)
                            .on_press(State::ask_forget_wifi);
                    }
                    SheetEntry::Signal => readout(ui, m, "Signal", Value::of(&signal)),
                    SheetEntry::Address => readout(ui, m, "Address", Value::of(&address)),
                    SheetEntry::Channel => readout(ui, m, "Channel", Value::of(&channel)),
                    SheetEntry::Security => {
                        readout(ui, m, "Security", Some(Value::Text(saved.security.label())))
                    }
                },
            );
        },
    );
    if confirm {
        // Cancel is focused, as nav asks.
        card(
            ui,
            m,
            CARD_WIDTH,
            Align::Center,
            State::cancel_forget_wifi,
            |ui| {
                choice(ui, m, "Forget", keys::WIFI_FORGET_CONFIRM, theme::RED, None)
                    .on_press(State::forget_wifi);
                choice(ui, m, "Cancel", keys::WIFI_FORGET_CANCEL, theme::TEXT, None)
                    .on_press(State::cancel_forget_wifi);
            },
        );
    }
}

/// The password field, in the clear, which Enter submits with `submit`.
fn password_field(
    ui: &mut Ui,
    m: &'static crate::board::Metrics,
    text: &PasswordText,
    submit: fn(&mut State),
) {
    field(
        ui,
        m,
        keys::WIFI_PASSWORD_FIELD,
        &text.0,
        State::wifi_password_mut,
    )
    .font(&font::MONO, m.body)
    .max_lines(2)
    .caret_width(CARET)
    .on_submit(submit)
    .on_active(State::field_active);
}

/// A network's password: to join it, or with `change`, its new one.
#[inline(never)]
pub(super) fn password(state: &State, ui: &mut Ui, ssid: &[u8], change: bool, text: &PasswordText) {
    let m = state.metrics();
    let name = ssid_text(ssid);
    titled_page(
        ui,
        |ui| header(ui, m, &name, "", theme::TEXT_TERTIARY),
        State::back,
        ROW,
        |ui| {
            label(ui, m, if change { "New password" } else { "Password" }).height(LABEL);
            password_field(ui, m, text, State::submit_wifi_password);
            submit(
                ui,
                m,
                if change { "Save" } else { "Join" },
                keys::WIFI_SUBMIT,
                text.valid(),
                State::submit_wifi_password,
                End::Nothing,
            );
        },
    );
}

/// A network that hides its name: its name, its security, and a password
/// where it takes one; while its security is being chosen, the choices
/// over it.
#[inline(never)]
pub(super) fn other(state: &State, ui: &mut Ui, page: &WifiPage) {
    let m = state.metrics();
    let WifiPage::Other {
        name,
        security,
        password,
        choosing,
    } = page
    else {
        return;
    };
    let ready = State::other_wifi_ready(page);
    let security = *security;
    titled_page(
        ui,
        |ui| header(ui, m, "Other network", "", theme::TEXT_TERTIARY),
        State::back,
        ROW,
        |ui| {
            label(ui, m, "Network name").height(LABEL);
            field(ui, m, keys::WIFI_NAME_FIELD, name, State::wifi_name_mut)
                .font(&font::MONO, m.body)
                .max_lines(1)
                .caret_width(CARET)
                .on_active(State::field_active);
            Row::new("Security", keys::WIFI_SECURITY)
                .end(End::ValueChevron(Value::Text(security.label())))
                .show(ui, m)
                .on_press(State::choose_wifi_security);
            if security.takes_password() {
                label(ui, m, "Password").height(LABEL);
                password_field(ui, m, password, State::submit_other_wifi);
            }
            submit(
                ui,
                m,
                "Join",
                keys::WIFI_SUBMIT,
                ready,
                State::submit_other_wifi,
                End::Nothing,
            );
        },
    );
    if *choosing {
        // The one in force is focused, as nav asks.
        card(
            ui,
            m,
            CARD_WIDTH,
            Align::Center,
            State::cancel_wifi_security,
            |ui| {
                for (i, choosable) in OTHER_SECURITY.into_iter().enumerate() {
                    choice(
                        ui,
                        m,
                        choosable.label(),
                        keys::wifi_security(i),
                        theme::TEXT,
                        Some(choosable == security),
                    )
                    .on_press(move |s: &mut State| s.set_wifi_security(i));
                }
            },
        );
    }
}

/// The Wi-Fi page as the engine paints it.
#[cfg(all(test, feature = "fixture"))]
mod tests {
    extern crate std;

    use std::vec;
    use std::vec::Vec;

    use core::time::Duration;

    use umsh_embedded_gui::{Framebuffer, Gui, Rect, Size};

    use super::*;
    use crate::board::Board;
    use crate::view::compare;

    /// The pixels of `frame`, `w` wide, within `rect`.
    fn crop(frame: &[u8], w: u32, rect: Rect) -> Vec<u8> {
        let mut out = Vec::new();
        for y in rect.origin.y..rect.bottom() {
            let row = (y as u32 * w) as usize;
            let (from, to) = (row + rect.origin.x as usize, row + rect.right() as usize);
            out.extend_from_slice(&frame[from * 2..to * 2]);
        }
        out
    }

    /// Wi-Fi turned off, IP multicast focused below its switch: the rows
    /// between go, so IP multicast's row moves up as the list scrolls back
    /// to its top, and its switch goes with it at once, each frame drawn
    /// in its row as it is at rest.
    #[test]
    fn a_switch_moves_with_its_row() {
        for board in [&Board::PAGER, &Board::TDECK] {
            let mut state = compare::state(board, |s| {
                s.open_wifi();
                s.refresh_settings();
                s.focus().request(keys::WIFI_IP_MULTICAST);
            });
            assert_eq!(state.wifi.enabled, Some(true));
            assert!(state.wifi.ip_multicast.is_some());
            let config = crate::view::config(board);
            let (w, h) = (config.size.width, config.size.height);
            let screen = Rect::new(Point::ZERO, Size::new(w, h));
            let mut gui = Gui::new(config);
            let mut frame = vec![0u8; (w * h * 2) as usize];
            // The IP multicast row at `ms`: where it is drawn, and its
            // pixels where all of it shows.
            let mut row = |gui: &mut Gui<State>, state: &mut State, ms: u64| {
                gui.settle(state, Duration::from_millis(ms));
                let _ = gui.paint(state, &mut Framebuffer::new(&mut frame, w, h).unwrap());
                let rect = gui
                    .rect_of(keys::WIFI_IP_MULTICAST)
                    .expect("IP multicast is built");
                let shows = rect.intersection(&screen) == Some(rect);
                (rect, shows.then(|| crop(&frame, w, rect)))
            };
            let _ = row(&mut gui, &mut state, 0);
            let (before, Some(still)) = row(&mut gui, &mut state, 1000) else {
                panic!("IP multicast is not in view");
            };

            state.toggle_wifi();
            state.refresh_settings();
            gui.state_changed();
            let mut frames = Vec::new();
            for ms in (1001..1000 + 180).step_by(16) {
                let (rect, drawn) = row(&mut gui, &mut state, ms);
                assert!(rect.origin.y != before.origin.y, "at {ms} ms");
                frames.push((ms, rect, drawn));
            }
            let (after, at_rest) = row(&mut gui, &mut state, 3000);
            assert!(after.origin.y < before.origin.y);
            // Where the list's rows begin, under the header.
            let top = gui
                .rect_of(keys::WIFI_ENABLED)
                .expect("the switch shows")
                .origin
                .y;
            let mut seen = 0;
            for (ms, rect, drawn) in frames {
                if let Some(drawn) = drawn.filter(|_| rect.origin.y >= top) {
                    assert!(drawn == still, "the switch lags its row at {ms} ms");
                    seen += 1;
                }
            }
            assert!(seen > 0, "the row never showed whole as it moved");
            assert!(at_rest == Some(still));
        }
    }
}
