//! Device › Limits: the level, Change PIN and Administrators; the PIN
//! screen, its digits drawn as dots; a new PIN; and the administrators.

use heapless::{String, Vec};
use umsh_embedded_gui::prelude::*;

use crate::limits::{LEVELS, PIN_MAX, PinNote, PinText, dots, level_name, wait_text};
use crate::model::{PeerId, State};
use crate::nav::{Guarded, keys};
use crate::view::header::{header, titled};
use crate::view::rows::{ROW as ITEM_ROW, add_row, item_row};
use crate::view::setting::{
    End, Label, Removal, Row, Value, page, readout, removal_card, titled_page,
};
use crate::view::{Ui, icon, line};
use crate::{font, theme};

/// The dots of a PIN, and between them.
const DOT: u32 = 14;
const DOT_GAP: u32 = 10;
/// The most saved peers Add administrator offers.
const CANDIDATES: usize = 64;

/// The levels, the one set checked, then Change PIN and Administrators.
#[inline(never)]
pub(super) fn limits(state: &State, ui: &mut Ui) {
    let m = state.metrics();
    let Some(limits) = state.limits() else {
        return;
    };
    let open = state.limits_open();
    // Limited from here, they hold at once: each row asks for the PIN.
    let locked = state.limited(crate::model::LimitsLevel::Settings);
    let mut admins: String<8> = String::new();
    let count = state.node.admin_count();
    if count > 0 {
        _ = core::fmt::write(&mut admins, format_args!("{count}"));
    }
    titled_page(
        ui,
        |ui| {
            titled(ui, m, "Limits", theme::TEXT, None, State::back, |ui| {
                if open {
                    line(ui, "Unlocked", &font::MEDIUM, m.small, theme::GREEN);
                }
            });
        },
        State::back,
        crate::view::setting::ROW,
        |ui| {
            for level in LEVELS {
                Row::new(level_name(level), keys::limits_level(level))
                    .checked(limits.level == level)
                    .limited(locked)
                    .show(ui, m)
                    .on_press(move |s| s.choose_limits(level));
            }
            if limits.pin_set {
                Row::new("Change PIN", keys::CHANGE_PIN)
                    .end(End::Chevron)
                    .limited(locked)
                    .show(ui, m)
                    .on_press(State::open_change_pin);
            } else {
                Row::new("Set PIN", keys::CHANGE_PIN)
                    .end(End::Chevron)
                    .limited(locked)
                    .show(ui, m)
                    .on_press(State::open_change_pin);
            }
            let end = Value::of(&admins).map_or(End::Chevron, End::ValueChevron);
            Row::new("Administrators", keys::ADMINISTRATORS)
                .end(end)
                .limited(locked)
                .show(ui, m)
                .on_press(State::open_admins);
        },
    );
}

/// The PIN screen, named for where it leads: a padlock, the digits typed
/// as dots, and what the last PIN came to.
#[inline(never)]
pub(super) fn pin(state: &State, ui: &mut Ui, pin: &PinText, then: Guarded, note: PinNote) {
    let pin_set = state.limits().is_some_and(|limits| limits.pin_set);
    let wait = state.pin_wait();
    let (text, color): (Option<String<24>>, Rgb565) = match note {
        _ if !pin_set => (
            Some(fixed("Set by an administrator")),
            theme::TEXT_SECONDARY,
        ),
        PinNote::Wait if wait > 0 => {
            let mut text = fixed("Try again in ");
            _ = text.push_str(&wait_text(wait));
            (Some(text), theme::AMBER)
        }
        PinNote::Wrong => (Some(fixed("Wrong PIN")), theme::RED),
        _ => (None, theme::TEXT),
    };
    pad(state, ui, then.title(), "Enter PIN", pin.len(), text, color);
}

/// A new PIN, typed once and then again.
#[inline(never)]
pub(super) fn new_pin(state: &State, ui: &mut Ui, pin: &PinText, again: bool, note: PinNote) {
    let prompt = if again { "Enter again" } else { "New PIN" };
    let text = (note == PinNote::Differ).then(|| fixed("PINs differ"));
    pad(state, ui, "Limits", prompt, pin.len(), text, theme::RED);
}

fn fixed(text: &str) -> String<24> {
    String::try_from(text).unwrap_or_default()
}

/// A PIN screen under `title`: a padlock, `prompt`, a dot for each of the
/// `typed` digits and room for more, and `note` in `color` under them.
/// The digits take what is typed: digits, Backspace, and Enter or a
/// press.
fn pad(
    state: &State,
    ui: &mut Ui,
    title: &'static str,
    prompt: &'static str,
    typed: usize,
    note: Option<String<24>>,
    color: Rgb565,
) {
    let m = state.metrics();
    ui.column(|ui| {
        header(ui, m, title, None, None, State::back);
        ui.button(keys::PIN_PAD, |ui, _| {
            ui.column(|ui| {
                ui.mask(&icon::PADLOCK).color(theme::TEXT_SECONDARY);
                line(ui, prompt, &font::BOLD, m.body, theme::TEXT);
                ui.row(|ui| {
                    for i in 0..dots(typed).min(PIN_MAX) {
                        if i < typed {
                            ui.circle().fill(theme::ACCENT).size(DOT, DOT);
                        } else {
                            ui.circle().border(2, theme::TEXT_TERTIARY).size(DOT, DOT);
                        }
                    }
                })
                .gap(DOT_GAP)
                .height(DOT + 8)
                .align_children(Align::Center);
                if let Some(note) = &note {
                    line(ui, note.as_str(), &font::SEMIBOLD, m.secondary, color);
                }
            })
            .gap(8)
            .align_children(Align::Center)
            .fill_width()
            .fill_height()
            .pad_top(12);
        })
        .fill_width()
        .fill_height()
        .on_press(State::submit_pin)
        .on_key(|s, key| match key {
            Key::Character(c) if c.is_ascii_digit() => {
                s.type_pin(c);
                KeyResponse::Handled
            }
            Key::Backspace => {
                s.erase_pin();
                KeyResponse::Handled
            }
            Key::Enter => {
                s.submit_pin();
                KeyResponse::Handled
            }
            _ => KeyResponse::Ignored,
        });
    })
    .fill_width()
    .fill_height()
    .focus_scope(Boundary::Stop)
    .on_back(State::back);
}

/// The administrators, each by the saved peer they are, then Add
/// administrator; while `confirm`, removing the one at that place asks.
#[inline(never)]
pub(super) fn admins(state: &State, ui: &mut Ui, confirm: Option<u8>) {
    let m = state.metrics();
    let node = state.node;
    let count = node.admin_count();
    page(ui, m, "Administrators", State::back, |ui| {
        ui.list(count, Extent::Fixed(ITEM_ROW), keys::admin, |ui, i, key| {
            let Some(admin) = node.admin_at(i) else {
                return;
            };
            let shown = admin.peer.and_then(|peer| node.peer(peer));
            let pressed = move |s: &mut State| s.ask_remove_admin(i);
            match shown {
                Some(peer) => {
                    item_row(ui, m, key, &peer.avatar, peer.name.as_str(), "").on_press(pressed);
                }
                None => {
                    let short = short_address(&admin.address);
                    Row::new(Label::Shown(&short), key)
                        .show(ui, m)
                        .on_press(pressed);
                }
            }
        });
        add_row(ui, m, "Add administrator", keys::ADD_ADMIN).on_press(State::open_add_admin);
    });
    if let Some(index) = confirm
        && let Some(admin) = node.admin_at(usize::from(index))
    {
        let name: String<32> = admin
            .peer
            .and_then(|peer| node.peer(peer))
            .map_or_else(|| short_address(&admin.address), |peer| peer.name);
        removal_card(
            ui,
            m,
            Removal::Named {
                label: "Remove",
                name: &name,
                confirm: keys::REMOVE_ADMIN_CONFIRM,
                cancel: keys::REMOVE_ADMIN_CANCEL,
                act: State::remove_admin,
            },
            State::cancel_remove_admin,
        );
    }
}

/// The start of `address`, starred where it is cut.
fn short_address(address: &str) -> String<32> {
    let mut short = String::new();
    for c in address.chars().take(8) {
        _ = short.push(c);
    }
    _ = short.push('*');
    short
}

/// The saved peers who are not administrators yet; pressing one adds
/// them.
#[inline(never)]
pub(super) fn add_admin(state: &State, ui: &mut Ui) {
    let m = state.metrics();
    let node = state.node;
    let candidates: Vec<PeerId, CANDIDATES> = state.admin_candidates().take(CANDIDATES).collect();
    page(ui, m, "Add administrator", State::back, |ui| {
        if candidates.is_empty() {
            readout(ui, m, "No saved peers", None);
            return;
        }
        ui.list(
            candidates.len(),
            Extent::Fixed(ITEM_ROW),
            |i| keys::admin_pick(candidates[i]),
            |ui, i, key| {
                let peer = candidates[i];
                if let Some(summary) = node.peer(peer) {
                    item_row(ui, m, key, &summary.avatar, summary.name.as_str(), "")
                        .on_press(move |s| s.add_admin(peer));
                }
            },
        );
    });
}
