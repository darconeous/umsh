//! A saved peer's session with forward secrecy, as the device node last
//! read it: where it stands, how long it has left and who asked for it,
//! how the last one ended, any session lost to a restart, and the one
//! thing to do about it. Backspace goes back.

use core::fmt::Write;

use heapless::String;

use crate::model::{PeerId, SecrecyOutcome, SecrecyStatus, State};
use crate::nav::keys;
use crate::theme;
use crate::view::Ui;
use crate::view::header::{about, titled};
use crate::view::setting::{Readout, Row, Value, titled_page};

/// The rows, and the step the wheel scrolls them by.
const ROW: u32 = 34;

/// Nothing where the peer is gone, or the device cannot hold a session.
#[inline(never)]
pub(super) fn view(state: &State, ui: &mut Ui, peer: PeerId) {
    let Some(summary) = state.peer(peer) else {
        return;
    };
    let m = state.metrics();
    let view = state.node.secrecy_view(peer).unwrap_or_default();
    let head = |ui: &mut Ui| {
        titled(ui, m, "PFS session", theme::TEXT, None, State::back, |ui| {
            about(ui, m, summary.name.as_str());
        });
    };
    titled_page(ui, head, State::back, ROW, |ui| {
        let readout = |ui: &mut Ui, label, value: Value<'_>| {
            Readout::new(label).value(value).height(ROW).show(ui, m);
        };
        let status = match view.status {
            SecrecyStatus::None => "None",
            SecrecyStatus::Starting => "Starting\u{2026}",
            SecrecyStatus::Active => "Active",
        };
        readout(ui, "Status", Value::Text(status));
        if view.status == SecrecyStatus::Active {
            if let Some(ends_in) = &view.ends_in {
                readout(ui, "Ends in", Value::Shown(ends_in));
            }
            let by = if view.started_here {
                Value::Text("You")
            } else {
                Value::Shown(&summary.name)
            };
            readout(ui, "Started by", by);
        } else if let Some(last) = view.last {
            let label = if last.attempt() {
                "Last attempt"
            } else {
                "Last session"
            };
            let mut ended_by: String<48> = String::new();
            if last == SecrecyOutcome::EndedByPeer {
                _ = write!(ended_by, "Ended by {}", summary.name);
            }
            readout(ui, label, outcome(last, &ended_by));
        }
        if view.status == SecrecyStatus::None
            && let Some(retired) = &view.retired
        {
            let value = if retired.closing {
                Value::Text("Closing\u{2026}")
            } else {
                Value::Shown(&retired.ends_in)
            };
            readout(ui, "Retired session", value);
        }
        let (label, act): (&str, fn(&mut State)) = match view.status {
            SecrecyStatus::None => ("Start session", State::start_pfs),
            SecrecyStatus::Starting if view.started_here => ("Cancel", State::end_pfs),
            SecrecyStatus::Starting | SecrecyStatus::Active => ("End session", State::end_pfs),
        };
        Row::new(label, keys::PFS_ACTION)
            .height(ROW)
            .show(ui, m)
            .on_press(act);
    });
}

/// How `last` reads; one the peer ended names them, as `ended_by` says.
fn outcome<'a>(last: SecrecyOutcome, ended_by: &'a String<48>) -> Value<'a> {
    Value::Text(match last {
        SecrecyOutcome::Expired => "Expired",
        SecrecyOutcome::EndedHere => "Ended by you",
        SecrecyOutcome::EndedByPeer => return Value::Shown(ended_by),
        SecrecyOutcome::Unanswered | SecrecyOutcome::NoResponse => "No response",
        SecrecyOutcome::TooMany => "Too many sessions",
        SecrecyOutcome::NotSent => "Couldn't send",
        SecrecyOutcome::Failed => "Failed",
    })
}
