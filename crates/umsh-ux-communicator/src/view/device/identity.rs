//! This node, and the code that shares it, a saved peer, or a joined
//! group.
//!
//! Identity: its title, as a chat's header shows a peer, over its whole
//! address, its name, which pressing edits in place, its code, on a board
//! with a GNSS receiver whether it shares its location, and whether
//! strangers' messages come in as requests. Leaving it keeps the name as
//! typed.
//!
//! Share: the code over the whole screen, with what it is beside it. A tap
//! anywhere, a press, or Backspace goes back.

use umsh_embedded_gui::prelude::*;
use umsh_embedded_gui::{Painter, Rect, Size};

use crate::board::Metrics;
use crate::model::{ChatKind, Shareable, State};
use crate::nav::{NameText, keys};
use crate::qr::QrImage;
use crate::settings_text::group_kind;
use crate::view::form::{address, edited_name};
use crate::view::header::{about, titled};
use crate::view::setting::{End, ROW, Row, shell, titled_page};
use crate::view::{Ui, line};
use crate::{font, theme};

/// The address's lines, its inset from the screen's edges, and its room
/// above.
const ADDRESS: u32 = 22;
const ADDRESS_INSET: u32 = 10;
const ADDRESS_GAP: u32 = 6;

/// This node's title, address, name, code, location sharing, and message
/// requests.
#[inline(never)]
pub(super) fn identity(state: &State, ui: &mut Ui, name: &NameText) {
    let m = state.metrics();
    let called = state.status.device_name.as_str();
    let called = if called.is_empty() { "No name" } else { called };
    let avatar = state.node.avatar();
    titled_page(
        ui,
        |ui| {
            titled(
                ui,
                m,
                called,
                theme::TEXT,
                Some(&avatar),
                State::leave_identity,
                |ui| about(ui, m, "This device"),
            );
        },
        State::leave_identity,
        ROW,
        |ui| {
            address(
                ui,
                &state.node.address(),
                &font::REGULAR,
                m.small,
                theme::TEXT_SECONDARY,
                m.width - 2 * ADDRESS_INSET,
                ADDRESS,
            )
            .pad_left(ADDRESS_INSET)
            .pad_top(ADDRESS_GAP)
            .fill_width();
            edited_name(
                ui,
                m,
                "Name",
                keys::IDENTITY_NAME,
                name,
                State::identity_name_mut,
                State::identity_name_active,
                ROW,
            );
            Row::new("View QR code", keys::IDENTITY_CODE)
                .end(End::Chevron)
                .show(ui, m)
                .on_press(State::open_identity_code);
            if let Some(on) = state.node.share_location() {
                Row::new("Share location", keys::SHARE_LOCATION)
                    .end(End::Switch(on))
                    .show(ui, m)
                    .on_press(State::toggle_share_location);
            }
            if let Some(refuse) = state.node.refuse_strangers() {
                Row::new("Allow message requests", keys::MESSAGE_REQUESTS)
                    .end(End::Switch(!refuse))
                    .show(ui, m)
                    .on_press(State::toggle_message_requests);
            }
        },
    );
}

/// The code's quiet zone, in modules.
const QUIET: u32 = 2;
/// The code's least margin above and below.
const MARGIN: u32 = 4;
/// The code from the screen's left, the column from the code, and the
/// column from the screen's right.
const INSET: u32 = 8;
const GAP: u32 = 12;
const TRAILING: u32 = 4;
/// The least the column beside the code takes: an address in three lines.
const COLUMN: u32 = 100;
/// The name's line, and each line under it.
const NAME: u32 = 40;
const LINE: u32 = 20;

/// The room the code takes: the screen's height below the strip, less
/// what the column takes beside it.
const fn room(m: &Metrics) -> u32 {
    let tall = m.below_strip() - 2 * MARGIN;
    let wide = m.width - INSET - GAP - TRAILING - COLUMN;
    if tall < wide { tall } else { wide }
}

/// The column beside the code.
const fn column(m: &Metrics) -> u32 {
    m.width - INSET - room(m) - GAP - TRAILING
}

/// The code that shares `what`, beside its name and its address or kind,
/// all one button that goes back.
#[inline(never)]
pub(super) fn share(state: &State, ui: &mut Ui, what: Shareable) {
    let m = state.metrics();
    let uri = state.node.share_uri(what);
    let peer = match what {
        Shareable::Peer(peer) => state.peer(peer),
        _ => None,
    };
    let (name, address_shown, kind) = match what {
        Shareable::Identity => (
            state.status.device_name.as_str(),
            Some(state.node.address()),
            None,
        ),
        // The address the link carries.
        Shareable::Peer(_) => (
            peer.as_ref().map_or("", |peer| peer.name.as_str()),
            uri.as_deref()
                .and_then(|uri| uri.strip_prefix("umsh:n:"))
                .and_then(|rest| rest.split(':').next())
                .and_then(|address| heapless::String::<44>::try_from(address).ok()),
            None,
        ),
        Shareable::Group(chat) => match state.chat(chat) {
            Some(chat) => (
                chat.name.as_str(),
                None,
                match chat.kind {
                    ChatKind::Group { access } => Some(group_kind(access)),
                    ChatKind::Peer { .. } => None,
                },
            ),
            None => ("", None, None),
        },
    };
    // The code is made again where it is painted; what it says says when.
    let revision = uri.map_or(0, |uri| hash(&uri));
    let room = room(m);
    shell(ui, |ui| {
        ui.button(keys::SHARE_CODE, |ui, _| {
            ui.row(|ui| {
                ui.canvas(revision, move |s, p, rect| code(s, what, room, p, rect))
                    .size(room, m.below_strip());
                ui.column(|ui| {
                    line(ui, name, &font::BOLD, m.body, theme::TEXT).height(NAME);
                    if let Some(shown) = &address_shown {
                        address(
                            ui,
                            shown,
                            &font::MONO,
                            m.small,
                            theme::TEXT_SECONDARY,
                            column(m),
                            LINE,
                        );
                    }
                    if let Some(kind) = kind {
                        ui.text_static(kind)
                            .font(&font::REGULAR, m.small)
                            .color(theme::TEXT_SECONDARY)
                            .lines(1)
                            .height(LINE);
                    }
                })
                .align_children(Align::Start)
                .fill_width();
            })
            .gap(GAP)
            .align_children(Align::Center)
            .pad_left(INSET)
            .pad_right(TRAILING)
            .fill_width()
            .fill_height();
        })
        .fill_width()
        .fill_height()
        .on_press(State::back);
    })
    .on_back(State::back);
}

/// The code that shares `what` on its light card, centered in `rect`: made
/// from the link as it is painted, at the largest scale that fits `room`.
fn code(state: &State, what: Shareable, room: u32, p: &mut Painter<'_>, rect: Rect) {
    let Some(code) = state
        .node
        .share_uri(what)
        .and_then(|uri| QrImage::encode(&uri, room, QUIET))
    else {
        return;
    };
    let scale = code.scale();
    let side = code.side() as usize;
    let card = (code.side() + 2 * QUIET) * scale;
    let at = rect.origin
        + Point::new(
            (rect.size.width.saturating_sub(card) / 2) as i32,
            (rect.size.height.saturating_sub(card) / 2) as i32,
        );
    p.fill(
        Rect::new(at, Size::new(card, card)),
        Corners::all(4),
        Rgb565::new(31, 63, 31),
    );
    let modules = at + Point::new((QUIET * scale) as i32, (QUIET * scale) as i32);
    for y in 0..side {
        // Each run of dark modules in a row as one rectangle.
        let mut x = 0;
        while x < side {
            if !code.dark(x, y) {
                x += 1;
                continue;
            }
            let start = x;
            while x < side && code.dark(x, y) {
                x += 1;
            }
            let origin =
                modules + Point::new((start as u32 * scale) as i32, (y as u32 * scale) as i32);
            let size = Size::new((x - start) as u32 * scale, scale);
            p.fill(Rect::new(origin, size), Corners::NONE, Rgb565::new(0, 0, 0));
        }
    }
}

/// FNV-1a of `text`: whether a link changed.
fn hash(text: &str) -> u32 {
    text.bytes().fold(0x811c_9dc5, |h, b| {
        (h ^ u32::from(b)).wrapping_mul(0x0100_0193)
    })
}
