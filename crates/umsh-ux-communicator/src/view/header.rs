//! A screen's header: the way back, an avatar, a title, and what follows
//! it. The conversation and every page under Device begin with one.

use umsh_embedded_gui::prelude::*;

use super::{Ui, icon, line};
use crate::avatar::AvatarStyle;
use crate::board::Metrics;
use crate::model::{ChatKind, GroupAccess, State, hops_text};
use crate::{font, theme};

/// A header's title from the screen's edge, where no arrow stands before it.
const LEADING: u32 = 10;
/// The back arrow from the screen's edge.
const ARROW_INSET: u32 = 4;
/// Between the back arrow and what follows it.
const ARROW_GAP: u32 = 6;
const AVATAR: u32 = 26;
/// Where a header's Back arrow is keyed: `nav::keys` would gain it.
const BACK: FocusKey = FocusKey(0x7E00_0000);

/// Back, the peer or group, and how far away a peer is or that it is a
/// group; or a screen's title alone. The arrow does `back`, as the
/// screen's Backspace does.
pub(super) fn header<R>(
    ui: &mut Ui,
    m: &'static Metrics,
    name: &str,
    avatar: Option<&AvatarStyle>,
    kind: Option<ChatKind>,
    back: impl Fn(&mut State) -> R + Copy + 'static,
) {
    // A group sent in the clear says so, in red.
    let clear = matches!(
        kind,
        Some(ChatKind::Group {
            access: GroupAccess::Clear
        })
    );
    let color = if clear { theme::RED } else { theme::TEXT };
    titled(ui, m, name, color, avatar, back, |ui| match kind {
        Some(ChatKind::Peer { hops, manual }) => {
            let hops = hops.map(hops_text);
            match (manual, hops) {
                (true, Some(hops)) => about(ui, m, format_args!("Manual \u{B7} {}", hops.as_str())),
                (true, None) => about(ui, m, "Manual"),
                (false, Some(hops)) => about(ui, m, hops.as_str()),
                (false, None) => {}
            }
        }
        Some(ChatKind::Group {
            access: GroupAccess::Clear,
        }) => about(ui, m, "Not encrypted"),
        Some(ChatKind::Group { .. }) => about(ui, m, "Group"),
        None => {}
    });
}

/// What a header says after the name.
pub(super) fn about(ui: &mut Ui, m: &Metrics, text: impl core::fmt::Display) {
    line(ui, text, &font::MEDIUM, m.small, theme::TEXT_TERTIARY);
}

/// Back, which does `back`, an avatar when there is one, `name` in
/// `color`, and what `about` adds after it.
pub(super) fn titled<R>(
    ui: &mut Ui,
    m: &'static Metrics,
    name: &str,
    color: Rgb565,
    avatar: Option<&AvatarStyle>,
    back: impl Fn(&mut State) -> R + Copy + 'static,
    about: impl FnOnce(&mut Ui),
) {
    bar(ui, m, back, |ui| {
        // One line, centered as a whole beside the arrow: on its own, the
        // smaller text after the name rounds to another row.
        ui.row(|ui| {
            if let Some(style) = avatar {
                super::avatar(ui, style, AVATAR);
            }
            // An emoji's name, a group's title, keeps its room; what
            // follows gives way.
            line(ui, name, &font::BOLD, m.body, color).no_shrink();
            about(ui);
        })
        .gap(ARROW_GAP)
        .align_children(Align::Center);
    });
}

/// A header's frame: its height and the rule under it, the way back, which
/// does `back`, and after it what `content` adds, in a row, before a
/// spacer.
pub(super) fn bar<R>(
    ui: &mut Ui,
    m: &'static Metrics,
    back: impl Fn(&mut State) -> R + Copy + 'static,
    content: impl FnOnce(&mut Ui),
) {
    ui.stack(|ui| {
        ui.row(|ui| {
            arrow(ui, m, back);
            content(ui);
            ui.spacer();
        })
        .gap(ARROW_GAP)
        .align_children(Align::Center)
        .pad_left(if m.back { 0 } else { LEADING })
        .fill_width()
        .height(m.header);
        super::rule(ui, 0);
    })
    .fill_width();
}

/// Whether a touch at `x`, `y` lands on a header's back arrow, or near
/// enough to take it: within the header's height, out to the gap after the
/// arrow.
pub(crate) fn on_back_arrow(m: &Metrics, x: i16, y: i16) -> bool {
    let (Ok(x), Ok(y)) = (u32::try_from(x), u32::try_from(y)) else {
        return false;
    };
    m.back
        && x < ARROW_INSET + icon::BACK.size().width + ARROW_GAP
        && (m.strip..m.strip + m.header).contains(&y)
}

/// The way back, for touch alone, where the board has touch: the keys have
/// Back. Its place is the header's height; a finger near it takes it. One
/// key, [`BACK`], keys every arrow: a screen has one.
pub(crate) fn arrow<R>(
    ui: &mut Ui,
    m: &'static Metrics,
    back: impl Fn(&mut State) -> R + Copy + 'static,
) {
    if !m.back {
        return;
    }
    ui.button(BACK, |ui, back| {
        ui.mask(&icon::BACK)
            .color(if back.pressed {
                theme::TEXT
            } else {
                theme::TEXT_TERTIARY
            })
            .align(Alignment::LEFT);
    })
    .pad_left(ARROW_INSET)
    .height(m.header)
    .role(Role::Pointer)
    .on_press(back);
}
