//! The rail: Chats, Peers, Map, and Device, beside the top-level lists.

use umsh_embedded_gui::Mask;
use umsh_embedded_gui::prelude::*;

use crate::board::Metrics;
use crate::model::{Section, State};
use crate::nav::keys;
use crate::view::{Ui, icon, line};
use crate::{font, theme};

/// The sections the rail holds.
const SECTIONS: u32 = 4;

/// The unread count's disc, and where it sits past the icon's corner.
const BADGE: u32 = 19;
const BADGE_OFFSET: Point = Point::new(7, -5);

/// The rail, its item for `shown` marked as the section beside it. Turning
/// stops at its ends; the arrow toward the list enters the section, as a
/// press does. With nowhere further back to go, Backspace locks a board
/// that has no lock button.
#[inline(never)]
pub(super) fn view(state: &State, ui: &mut Ui, shown: Section) {
    let m = state.metrics();
    let unread = state.unread_chats();
    ui.stack(|ui| {
        ui.column(|ui| {
            item(
                ui,
                m,
                Section::Chats,
                "Chats",
                &icon::RAIL_CHATS,
                shown,
                unread,
            );
            item(ui, m, Section::Peers, "Peers", &icon::PEERS, shown, 0);
            item(ui, m, Section::Map, "Map", &icon::MAP, shown, 0);
            item(ui, m, Section::Device, "Device", &icon::DEVICE, shown, 0);
        })
        .align_children(Align::Start)
        .align(Alignment::LEFT)
        .focus_scope(Boundary::Stop)
        .on_key(|s, key| match key {
            Key::Backspace if !s.board.controls.lock_button => {
                s.lock();
                KeyResponse::Handled
            }
            Key::RightArrow => match s.focus().current().and_then(keys::section) {
                Some(section) => {
                    s.enter_section(section);
                    KeyResponse::Handled
                }
                None => KeyResponse::Ignored,
            },
            _ => KeyResponse::Ignored,
        });
        ui.rect()
            .fill(theme::LINE)
            .width(1)
            .fill_height()
            .align(Alignment::RIGHT);
    })
    .width(m.rail)
    .fill_height()
    .fill(theme::CHROME);
}

/// One section's item: its icon over its name, in the accent while its
/// section is shown, boxed while focused and marked at its edge while
/// shown and not focused. Pressing it enters the section's list.
#[inline(never)]
fn item(
    ui: &mut Ui,
    m: &'static Metrics,
    section: Section,
    name: &'static str,
    glyph: &'static Mask,
    shown: Section,
    badge: usize,
) {
    let active = section == shown;
    let color = if active {
        theme::ACCENT
    } else {
        theme::TEXT_TERTIARY
    };
    let cell = m.below_strip() / SECTIONS;
    ui.button(keys::rail(section), |ui, item| {
        ui.stack(|ui| {
            ui.column(|ui| {
                ui.stack(|ui| {
                    ui.mask(glyph).color(color);
                    if badge > 0 {
                        count(ui, m, badge);
                    }
                });
                line(ui, name, &font::BOLD, m.rail_label, color);
            })
            .align_children(Align::Center);
        })
        .align_children(Alignment::CENTER)
        .size(m.rail - 9, cell - 8)
        .radius(7)
        .when(item.focused, |look| {
            look.fill(theme::FOCUS).border(2, theme::ACCENT)
        });
        if active && !item.focused {
            ui.rect()
                .fill(theme::ACCENT)
                .radius(2)
                .size(4, cell - 20)
                .align(Alignment::LEFT);
        }
    })
    .size(m.rail - 1, cell)
    .on_press(move |s| s.enter_section(section));
}

/// The count of chats with unread messages, on the Chats icon's corner.
fn count(ui: &mut Ui, m: &Metrics, count: usize) {
    ui.stack(|ui| {
        ui.circle().fill(theme::RED).size(BADGE, BADGE);
        // Two digits may be wider than the disc: they spill past it.
        ui.text(count)
            .font(&font::BOLD, m.small)
            .color(Rgb565::new(31, 63, 31))
            .lines(1)
            .no_shrink();
    })
    .align_children(Alignment::CENTER)
    .align(Alignment::TOP_RIGHT)
    .offset(BADGE_OFFSET);
}
