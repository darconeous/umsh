//! How a message reached this device, or which repeaters carried mine:
//! the rows of the iOS details sheet that a reader on a communicator needs,
//! and who reacted to it. The wheel scrolls through them a row at a time,
//! and stops on each repeater, which a press opens or asks who it is.
//! Backspace, and the header's arrow, go back.

use core::fmt::Write;

use heapless::{String, Vec};
use umsh_embedded_gui::prelude::*;

use crate::board::Metrics;
use crate::model::{Details, MAX_REPEATERS, Reactor, State};
use crate::nav::keys;
use crate::view::reaction::face;
use crate::view::route::path::repeater_row;
use crate::view::setting::{ROW, Readout, Value, page};
use crate::view::{Ui, avatar, line};
use crate::{font, theme};

/// The rows' text, and a reactor's avatar, from the list's edge.
const INSET: u32 = 12;
const AVATAR: u32 = 26;
/// A reactor's name, past their avatar.
const NAME_X: u32 = INSET + AVATAR + 10;
/// A reactor's reaction from the list's trailing edge.
const TRAILING: u32 = 14;
/// A caption over a section of rows, and the hint under the repeaters.
const CAPTION: u32 = 30;

/// One row of the list.
#[derive(Clone, Copy)]
enum Entry {
    /// What is known, and who reacted: one block, which the wheel scrolls
    /// through a row at a time.
    Block,
    /// The repeater at this place.
    Repeater(u8),
    /// How many repeats named nobody, and that names may be wrong.
    Note,
}

impl Entry {
    fn key(self) -> FocusKey {
        match self {
            Self::Block => keys::DETAIL_LIST,
            Self::Repeater(i) => keys::repeater(usize::from(i)),
            Self::Note => keys::DETAIL_NOTE,
        }
    }
}

/// The block, each repeater, and the note.
const ENTRIES: usize = MAX_REPEATERS + 2;

/// What is known of a message: `inbound`, received rather than sent, at
/// `time` in local time where it is known; `direct`, in a direct chat,
/// which says whether it had forward secrecy, where one received in a
/// channel says that its sender is not verified.
#[inline(never)]
pub(super) fn view(
    state: &State,
    ui: &mut Ui,
    details: &Details,
    inbound: bool,
    direct: bool,
    time: Option<String<8>>,
) {
    let m = state.metrics();
    let identifying = state.identifying();
    let phase = state.spinner_phase();
    let anonymous = details.anonymous;
    // A name matched by a hint may be another node's.
    let matched = details.repeaters.iter().any(|r| r.address.is_some());
    let repeated = !details.repeaters.is_empty() || anonymous > 0;
    let mut entries: Vec<Entry, ENTRIES> = Vec::new();
    _ = entries.push(Entry::Block);
    for i in 0..details.repeaters.len() {
        _ = entries.push(Entry::Repeater(i as u8));
    }
    if anonymous > 0 || matched {
        _ = entries.push(Entry::Note);
    }
    let time = time.as_ref();
    page(ui, m, "Message details", State::back, |ui| {
        ui.list(
            entries.len(),
            Extent::Natural {
                estimate: ROW,
                remember: ENTRIES as u16,
            },
            |i| entries[i].key(),
            |ui, i, key| match entries[i] {
                Entry::Block => {
                    ui.button(key, |ui, _| {
                        ui.column(|ui| block(ui, m, details, inbound, direct, repeated, time))
                            .fill_width();
                    })
                    .fill_width();
                }
                Entry::Repeater(i) => {
                    let index = usize::from(i);
                    if let Some(repeater) = details.repeaters.get(index) {
                        let waiting = identifying.contains(&repeater.hint);
                        repeater_row(ui, m, key, repeater, waiting, phase)
                            .on_press(move |s: &mut State| s.open_repeater(index));
                    }
                }
                Entry::Note => {
                    ui.button(key, |ui, _| {
                        ui.column(|ui| note(ui, m, anonymous, matched)).fill_width();
                    })
                    .fill_width();
                }
            },
        );
    });
}

/// The readouts for what is known, who reacted, and, when mine was
/// `repeated`, the caption over the repeaters under it.
#[inline(never)]
fn block(
    ui: &mut Ui,
    m: &'static Metrics,
    details: &Details,
    inbound: bool,
    direct: bool,
    repeated: bool,
    time: Option<&String<8>>,
) {
    // A true minus, as the mockup sets it.
    let minus = |negative: bool| if negative { "\u{2212}" } else { "" };
    let mut text: String<24> = String::new();
    if let Some(time) = time {
        let name = if inbound { "Received" } else { "Sent" };
        Readout::new(name).value(Value::Shown(time)).show(ui, m);
    }
    if let Some(hops) = details.hops {
        Readout::new("Hops").value(Value::Shown(&hops)).show(ui, m);
    }
    if !details.route.is_empty() {
        Readout::new("Route")
            .value(Value::Shown(&details.route))
            .show(ui, m);
    }
    if let Some(rssi) = details.rssi {
        text.clear();
        _ = write!(text, "{}{} dBm", minus(rssi < 0), rssi.unsigned_abs());
        Readout::new("Signal")
            .value(Value::Shown(&text))
            .show(ui, m);
    }
    if let Some(snr) = details.snr {
        let (sign, tenths) = (minus(snr < 0), snr.unsigned_abs());
        text.clear();
        _ = write!(text, "{sign}{}.{} dB", tenths / 10, tenths % 10);
        Readout::new("Signal-to-noise")
            .value(Value::Shown(&text))
            .show(ui, m);
    }
    // A channel message only claims its sender, since anyone who holds the
    // channel's key could have sent it, unless its frame signature verified.
    if inbound && !direct {
        let verified = if details.sender_verified {
            "Verified"
        } else {
            "Not verified"
        };
        Readout::new("Sender").value(verified).show(ui, m);
    }
    if direct {
        let secret = if details.forward_secret { "Yes" } else { "No" };
        Readout::new("Forward secrecy").value(secret).show(ui, m);
    }
    if !details.reactors.is_empty() {
        caption(ui, m, "Reactions");
    }
    for reactor in &details.reactors {
        reactor_row(ui, m, reactor);
    }
    if repeated {
        caption(ui, m, "Repeated by");
    }
}

/// The caption over a section of rows.
fn caption(ui: &mut Ui, m: &'static Metrics, text: &'static str) {
    ui.stack(|ui| {
        line(ui, text, &font::BOLD, m.small, theme::TEXT_SECONDARY).align(Alignment::BOTTOM_LEFT);
    })
    .pad_left(INSET)
    .fill_width()
    .height(CAPTION);
}

/// Someone's reaction: who, and the glyph for it.
fn reactor_row(ui: &mut Ui, m: &'static Metrics, reactor: &Reactor) {
    ui.stack(|ui| {
        ui.row(|ui| {
            match &reactor.name {
                Some(name) => line(ui, &**name, &font::REGULAR, m.body, theme::TEXT),
                None => line(ui, "You", &font::REGULAR, m.body, theme::TEXT),
            };
            ui.spacer();
            face(ui, reactor.reaction, m.body);
        })
        .gap(8)
        .align_children(Align::Center)
        .pad_left(NAME_X)
        .pad_right(TRAILING)
        .fill_width()
        .fill_height();
        ui.stack(|ui| avatar(ui, &reactor.avatar, AVATAR))
            .width(AVATAR)
            .fill_height()
            .align_children(Alignment::CENTER)
            .margin_left(INSET)
            .align(Alignment::LEFT);
    })
    .fill_width()
    .height(ROW);
}

/// What is said under the repeaters: how many repeats named none, and that
/// a `matched` name may be another node's.
fn note(ui: &mut Ui, m: &'static Metrics, anonymous: u16, matched: bool) {
    if anonymous > 0 {
        Readout::new("Unidentified")
            .value(Value::Shown(&anonymous))
            .show(ui, m);
    }
    if matched {
        ui.stack(|ui| {
            ui.text_static("Names are matched by hint and may be wrong.")
                .font(&font::REGULAR, m.small)
                .color(theme::TEXT_TERTIARY)
                .lines(1)
                .align(Alignment::LEFT);
        })
        .pad_left(INSET)
        .fill_width()
        .height(CAPTION);
    }
}
