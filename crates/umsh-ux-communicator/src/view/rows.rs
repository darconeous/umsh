//! The rows of the lists of chats, peers, and groups: a row 44 tall that
//! fills and marks its leading edge in the accent while focused, its
//! avatar in a leading column, and the signal bars a peer's route shows.

use core::fmt::Display;

use umsh_embedded_gui::prelude::*;

use umsh_embedded_gui::Mask;

use super::{Node, Ui, avatar, icon, line, rule};
use crate::avatar::AvatarStyle;
use crate::board::Metrics;
use crate::{font, theme};

/// A list row's height.
pub(crate) const ROW: u32 = 44;
/// The avatar of a list row.
pub(crate) const AVATAR: u32 = 34;
/// From the list's leading edge to the text, past the avatar's column.
pub(crate) const TEXT_X: u32 = 51;
/// The accent along a lit row's leading edge.
const EDGE: u32 = 4;
/// A signal bar's width, the gap between two, and the first one's height
/// and how much taller each next one is.
const BAR: u32 = 3;
const BAR_GAP: u32 = 2;
const BAR_BASE: u32 = 4;
const BAR_STEP: u32 = 3;
/// How wide [`bars`] are.
pub(crate) const BARS_WIDTH: u32 = 4 * BAR + 3 * BAR_GAP;

/// When a list row shows lit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Lit {
    /// While focused.
    #[default]
    Focus,
    /// While focused, or while `true`: a chat whose menu is open over it.
    Held(bool),
    /// While focused; filled with no accent at its edge while `true`: the
    /// result Enter opens, while Find's field has focus.
    Tint(bool),
}

/// How a list row looks: when it is lit, where its text starts, which is
/// where the rule under it starts, and whether it is ruled under at all
/// (Find's results are not).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RowLook {
    pub lit: Lit,
    pub column: u32,
    pub rule: bool,
}

impl Default for RowLook {
    fn default() -> Self {
        Self {
            lit: Lit::Focus,
            column: TEXT_X,
            rule: true,
        }
    }
}

/// A list's row under `key`: what `content` adds, told how the row stands;
/// filled, and marked with the accent at its leading edge, while `look`
/// says it is lit; over a rule from its text to its trailing edge while it
/// is not, where `look` has one.
pub(crate) fn list_row(
    ui: &mut Ui,
    key: FocusKey,
    look: RowLook,
    content: impl FnOnce(&mut Ui, Interaction),
) -> Node<'_, kind::Button> {
    let row = ui
        .button(key, |ui, row| {
            content(ui, row);
            let (edge, fill) = lights(look.lit, row.focused);
            if edge {
                ui.rect()
                    .fill(theme::ACCENT)
                    .width(EDGE)
                    .fill_height()
                    .align(Alignment::LEFT);
            } else if !fill && look.rule {
                rule(ui, look.column);
            }
        })
        .fill_width();
    let (_, fill) = lights(look.lit, row.interaction().focused);
    row.when(fill, |row| row.fill(theme::FOCUS))
}

/// Whether a row `lit` so shows the accent at its edge, and whether it is
/// filled, as it is `focused` or not.
fn lights(lit: Lit, focused: bool) -> (bool, bool) {
    match lit {
        Lit::Focus => (focused, focused),
        Lit::Held(held) => (focused || held, focused || held),
        Lit::Tint(tint) => (focused, focused || tint),
    }
}

/// The row heading a list that adds to it, saying `name` in the accent
/// after a plus.
pub(crate) fn add_row<'a>(
    ui: &'a mut Ui,
    m: &'static Metrics,
    name: &str,
    key: FocusKey,
) -> Node<'a, kind::Button> {
    action_row(ui, m, name, key, &icon::ADD, None)
}

/// A row heading a list or a section of one with what it does, saying
/// `name` after `glyph` in the accent; dimmed, while `waiting` says what
/// it waits for at its trailing edge.
pub(crate) fn action_row<'a>(
    ui: &'a mut Ui,
    m: &'static Metrics,
    name: &str,
    key: FocusKey,
    glyph: &'static Mask,
    waiting: Option<&str>,
) -> Node<'a, kind::Button> {
    let color = if waiting.is_some() {
        theme::TEXT_TERTIARY
    } else {
        theme::ACCENT
    };
    list_row(ui, key, RowLook::default(), |ui, _| {
        ui.row(|ui| {
            line(ui, name, &font::SEMIBOLD, m.body, color);
            ui.spacer();
            if let Some(waiting) = waiting {
                line(ui, waiting, &font::SEMIBOLD, m.small, theme::TEXT_TERTIARY).no_shrink();
            }
        })
        .gap(4)
        .align_children(Align::Center)
        .pad_left(TEXT_X)
        .pad_right(10)
        .fill_width()
        .height(ROW);
        ui.mask(glyph)
            .color(color)
            .width(TEXT_X)
            .align(Alignment::LEFT);
    })
}

/// A row for one peer or group: its `avatar`, its `name`, and what it is
/// (`about`) at its end.
pub(crate) fn item_row<'a>(
    ui: &'a mut Ui,
    m: &'static Metrics,
    key: FocusKey,
    style: &AvatarStyle,
    name: impl Display,
    about: &'static str,
) -> Node<'a, kind::Button> {
    list_row(ui, key, RowLook::default(), |ui, _| {
        ui.row(|ui| {
            line(ui, name, &font::SEMIBOLD, m.body, theme::TEXT);
            ui.spacer();
            line(ui, about, &font::REGULAR, m.secondary, theme::TEXT_TERTIARY);
        })
        .gap(8)
        .align_children(Align::Center)
        .pad_left(TEXT_X)
        .pad_right(10)
        .fill_width()
        .fill_height();
        ui.stack(|ui| avatar(ui, style, AVATAR))
            .width(TEXT_X)
            .fill_height()
            .align_children(Alignment::CENTER)
            .align(Alignment::LEFT);
    })
}

/// Four bars, rising, the first `lit` of them in `color`: how well a hop
/// was heard.
pub(crate) fn bars(ui: &mut Ui, lit: u8, color: Rgb565) {
    ui.row(|ui| {
        for i in 0..4u8 {
            ui.rect()
                .fill(if i < lit { color } else { theme::TEXT_TERTIARY })
                .radius(1)
                .size(BAR, BAR_BASE + u32::from(i) * BAR_STEP);
        }
    })
    .gap(BAR_GAP)
    .align_children(Align::End);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Held lights a row as focus does; a tint fills it with no accent at
    /// its edge, and focus over a tint is focus.
    #[test]
    fn a_row_lights_as_its_look_says() {
        assert_eq!(lights(Lit::Focus, false), (false, false));
        assert_eq!(lights(Lit::Focus, true), (true, true));
        assert_eq!(lights(Lit::Held(true), false), (true, true));
        assert_eq!(lights(Lit::Held(false), false), (false, false));
        assert_eq!(lights(Lit::Tint(true), false), (false, true));
        assert_eq!(lights(Lit::Tint(true), true), (true, true));
        assert_eq!(lights(Lit::Tint(false), true), (true, true));
    }
}
