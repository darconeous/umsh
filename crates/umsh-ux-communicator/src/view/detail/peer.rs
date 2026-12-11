//! A peer, saved or only heard, under a header that stays put and says who
//! they are: their whole address, then one focusable list of actions and
//! readouts that the wheel scrolls through. A peer not saved offers Save
//! peer after Message, and has no forward secrecy and no Forget. Their alias
//! is edited in place, and naming them saves them; Forget is last and asks
//! to confirm. Backspace, and the arrow, go back, keeping an alias being
//! typed.

use super::removal;
use crate::map::compass;
use crate::model::{
    PeerDetail, PeerId, PlaceId, Placed, SecrecyStatus, State, hops_text, meters_between,
};
use crate::nav::{Ask, JoinName, keys};
use crate::view::Ui;
use crate::view::form::{address, edited_name};
use crate::view::header::{about as after, titled};
use crate::view::setting::{End, ROW as NAME_ROW, Readout, Removal, Row, Value, titled_page};
use crate::{font, theme};

/// The rows, and the step the wheel scrolls them by.
const ROW: u32 = 34;
/// The address's lines, and its inset from the screen's edges.
const ADDRESS: u32 = 22;
const INSET: u32 = 10;

/// Nothing where the peer is gone since the screen opened.
#[inline(never)]
pub(super) fn view(
    state: &State,
    ui: &mut Ui,
    peer: PeerId,
    detail: &PeerDetail,
    alias: &JoinName,
    confirm: Option<Ask>,
    requested: bool,
) {
    let Some(summary) = state.peer(peer) else {
        return;
    };
    let m = state.metrics();
    let messages = state.shown_messages();
    // What the peer calls itself, when an alias here hides it.
    let advertised = detail
        .advertised
        .as_deref()
        .filter(|own| detail.alias.as_deref().is_some_and(|alias| alias != *own));
    let mut about: heapless::String<48> = heapless::String::new();
    _ = about.push_str(if detail.saved {
        "Saved peer"
    } else {
        "Unsaved peer"
    });
    if let Some(hops) = summary.hops {
        _ = about.push_str(" \u{B7} ");
        _ = about.push_str(&hops_text(hops));
    }
    let route = detail.route.as_deref().unwrap_or_default();
    // Only saved peers are reached: a node not saved is only shown, but
    // the peer just met in person may still be saved.
    let reach = detail.saved || !state.saved_only();
    let may_save = state.may_save_peer(peer);
    let forget_locked = state.limited(crate::model::LimitsLevel::Supervised);
    let back = |s: &mut State| {
        s.back_from_peer();
    };
    let head = |ui: &mut Ui| {
        titled(
            ui,
            m,
            &summary.name,
            theme::TEXT,
            Some(&summary.avatar),
            back,
            |ui| {
                after(ui, m, about.as_str());
            },
        );
    };
    titled_page(ui, head, back, ROW, |ui| {
        address(
            ui,
            &detail.address,
            &font::REGULAR,
            m.small,
            theme::TEXT_SECONDARY,
            m.width - 2 * INSET,
            ADDRESS,
        )
        .pad_left(INSET)
        .fill_width();
        let row = |name, key| Row::new(name, key).height(ROW);
        if reach {
            row("Message", keys::PEER_MESSAGE)
                .end(End::Chevron)
                .show(ui, m)
                .on_press(State::message_peer);
        }
        if !detail.saved && may_save {
            row("Save peer", keys::PEER_SAVE)
                .show(ui, m)
                .on_press(State::save_shown_peer);
        }
        row("View QR code", keys::PEER_CODE)
            .end(End::Chevron)
            .show(ui, m)
            .on_press(State::open_peer_code);
        row("Share contact", keys::PEER_SHARE)
            .end(End::Chevron)
            .show(ui, m)
            .on_press(State::share_contact);
        if let Some(placed) = state.node.locate(&PlaceId::Node(detail.address.clone())) {
            let at = located(state, &placed);
            row("Location", keys::PEER_LOCATION)
                .end(End::ValueChevron(Value::Shown(&at)))
                .show(ui, m)
                .on_press(State::open_map_on_peer);
        }
        // As tall as other pages' names. Naming a node saves it.
        if reach {
            edited_name(
                ui,
                m,
                "Alias",
                keys::PEER_ALIAS,
                alias,
                State::peer_alias_mut,
                State::peer_alias_active,
                NAME_ROW,
            );
        }
        if let Some(own) = advertised {
            Readout::new("Advertised name")
                .value(Value::Shown(&own))
                .height(ROW)
                .show(ui, m);
        }
        row("Route", keys::PEER_ROUTE)
            .end(End::ValueChevron(Value::Shown(&route)))
            .show(ui, m)
            .on_press(State::open_route);
        Readout::new("Last heard")
            .value(Value::of(&detail.heard))
            .height(ROW)
            .show(ui, m);
        if let Some(secrecy) = detail.secrecy.filter(|_| reach) {
            row("Automatic PFS", keys::PEER_SECRECY)
                .end(End::Switch(detail.forward_secrecy))
                .show(ui, m)
                .on_press(State::toggle_forward_secrecy);
            let session = match secrecy {
                SecrecyStatus::None => "None",
                SecrecyStatus::Starting => "Starting\u{2026}",
                SecrecyStatus::Active => "Active",
            };
            row("PFS session", keys::PEER_PFS)
                .end(End::ValueChevron(Value::Text(session)))
                .show(ui, m)
                .on_press(State::open_pfs);
        }
        if detail.forwards {
            row("Neighbors", keys::PEER_NEIGHBORS)
                .end(End::Chevron)
                .show(ui, m)
                .on_press(State::open_neighbors);
        }
        if reach {
            row("Ping", keys::PEER_PING)
                .end(End::Chevron)
                .show(ui, m)
                .on_press(State::open_ping);
            row("Refresh identity", keys::PEER_IDENTITY)
                .end(if requested {
                    End::Value(Value::Text("Requested"))
                } else {
                    End::Nothing
                })
                .show(ui, m)
                .on_press(State::request_peer_identity);
        }
        if messages > 0 {
            row("Clear messages", keys::CLEAR_MESSAGES)
                .danger()
                .show(ui, m)
                .on_press(State::ask_clear_messages);
        }
        if detail.saved {
            row("Forget", keys::PEER_FORGET)
                .danger()
                .limited(forget_locked)
                .show(ui, m)
                .on_press(State::ask_forget);
        }
    });
    if let Some(asked) = confirm {
        let forget = Removal::Named {
            label: "Forget",
            name: &summary.name,
            confirm: keys::FORGET_CONFIRM,
            cancel: keys::FORGET_CANCEL,
            act: State::forget_peer,
        };
        removal(ui, m, asked, forget, messages);
    }
}

/// Where a placed peer is from the device, such as `1.2 km NE`; without a
/// fix, how long ago they were heard.
fn located(state: &State, placed: &Placed) -> heapless::String<24> {
    let mut text = heapless::String::new();
    match state.own_fix() {
        Some(fix) => {
            let far = crate::view::map::distance(meters_between(fix, placed.position));
            _ = core::fmt::write(
                &mut text,
                format_args!("{far} {}", compass(fix, placed.position).label()),
            );
        }
        None => _ = text.push_str(&placed.heard),
    }
    text
}
