//! About: what the device is and runs, and the credits for what its
//! firmware is built from.

use heapless::String;
use umsh_embedded_gui::prelude::*;

use crate::model::State;
use crate::nav::keys;
use crate::settings_text::size;
use crate::view::setting::{End, Row, Value, page, readout};
use crate::view::{Ui, rule};
use crate::{font, models, theme};

/// From the screen's edge to an entry's text and rule.
const INSET: u32 = 12;
/// Between an entry's outline and the list's edge.
const MARGIN: u32 = 4;

/// The firmware's parts, each with its license, ahead of the crates.
const PARTS: [(&str, &str); 7] = [
    ("UMSH", "MIT OR Apache-2.0\numsh.dev"),
    (
        "Twemoji",
        "\u{A9} 2014\u{2013}2021 Twitter\n\
         \u{A9} 2022\u{2013}present Jason Sofonia & Justine De Caires\n\
         CC BY 4.0\n\
         Rasterized, color-reduced, and compressed\n\
         creativecommons.org/licenses/by/4.0",
    ),
    (
        "M PLUS 1, M PLUS Code",
        "\u{A9} 2021 The M+ FONTS Project Authors\nSIL Open Font License 1.1",
    ),
    (
        "Unicode emoji data and character names",
        "\u{A9} 2025 Unicode, Inc.\nUnicode License v3",
    ),
    (
        "Helvetica bitmap fonts (X11)",
        "\u{A9} 1984\u{2013}1989, 1994 Adobe Systems Incorporated\n\
         \u{A9} 1988, 1994 Digital Equipment Corporation\n\
         Adobe is a trademark of Adobe Systems Incorporated which may be \
         registered in certain jurisdictions. Permission to use these \
         trademarks is hereby granted only in association with the images \
         described in this file.\n\
         Permission to use, copy, modify, distribute and sell this software \
         and its documentation for any purpose and without fee is hereby \
         granted, provided that the above copyright notices appear in all \
         copies and that both those copyright notices and this permission \
         notice appear in supporting documentation, and that the names of \
         Adobe Systems and Digital Equipment Corporation not be used in \
         advertising or publicity pertaining to distribution of the software \
         without specific, written prior permission. Adobe Systems and \
         Digital Equipment Corporation make no representations about the \
         suitability of this software for any purpose. It is provided \
         \"as is\" without express or implied warranty.",
    ),
    (
        "FreeUniversal",
        "\u{A9} 2009 Stephen Wilson\n\
         Sil-Sophia \u{A9} 1994\u{2013}2008 SIL International\n\
         SIL Open Font License 1.1",
    ),
    ("04b_03", "\u{A9} 1998\u{2013}2003 YuJi Oshimoto\nFreeware"),
];

/// The crates the firmware links, by license: lines of a license, a
/// colon, and the crates under it. `make crate-notices` writes it.
const CRATES: &str = include_str!("../../../crates.txt");

/// The device's name, model, firmware and storage, and the way to the
/// credits.
#[inline(never)]
pub(super) fn about(state: &State, ui: &mut Ui) {
    let m = state.metrics();
    let about = state.node.about();
    let mut storage: String<24> = String::new();
    _ = core::fmt::write(
        &mut storage,
        format_args!("{} of {}", size(about.stored), size(about.quota)),
    );
    let model = models::name(state.board.model).filter(|name| !name.is_empty());
    page(ui, m, "About", State::back, |ui| {
        readout(ui, m, "Name", Value::of(&state.status.device_name));
        readout(ui, m, "Model", model.map(Value::Text));
        let firmware = state.firmware;
        readout(
            ui,
            m,
            "Firmware",
            (!firmware.is_empty()).then_some(Value::Text(firmware)),
        );
        readout(ui, m, "Storage", Value::of(&storage));
        Row::new("Credits", keys::CREDITS)
            .end(End::Chevron)
            .show(ui, m)
            .on_press(State::open_credits);
    });
}

/// The firmware's parts and the crates it links, each with its license.
/// Nothing here takes focus: turning scrolls it.
#[inline(never)]
pub(super) fn credits(state: &State, ui: &mut Ui) {
    let m = state.metrics();
    page(ui, m, "Credits", State::back, |ui| {
        for (name, body) in PARTS {
            entry(ui, m.body, m.small, name, body);
        }
        ui.text_static("Rust crates")
            .font(&font::BOLD, m.secondary)
            .color(theme::TEXT_SECONDARY)
            .lines(1)
            .fill_width()
            .pad_left(INSET)
            .pad_y(6);
        for (license, crates) in CRATES.lines().filter_map(|line| line.split_once(": ")) {
            entry(ui, m.body, m.small, license, crates);
        }
    });
}

/// An entry of the credits: `name`, and below it `body`'s lines, which
/// wrap, over a rule. It takes no focus.
fn entry(ui: &mut Ui, size: u32, small: u32, name: &'static str, body: &'static str) {
    ui.stack(|ui| {
        ui.column(|ui| {
            ui.text_static(name)
                .font(&font::REGULAR, size)
                .color(theme::TEXT);
            ui.text_static(body)
                .font(&font::REGULAR, small)
                .color(theme::TEXT_SECONDARY);
        })
        .gap(2)
        .align_children(Align::Start)
        .fill_width()
        .pad_x(INSET - MARGIN)
        .pad_y(6);
        rule(ui, INSET);
    })
    .fill_width()
    .pad_x(MARGIN)
    .pad_y(1);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_license_is_named_before_its_crates() {
        assert!(CRATES.lines().count() > 0);
        assert!(CRATES.lines().all(|line| line.split_once(": ").is_some()));
    }
}
