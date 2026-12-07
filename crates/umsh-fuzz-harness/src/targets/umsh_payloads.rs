//! The application payloads behind a frame's payload type.

use umsh_core::OptionNumber;
use umsh_core::route_report::{ROUTE_REPORT_FIXED_LEN, ReportedCopy, RouteReport};
use umsh_node::NodeIdentityPayload;
use umsh_node::location::NodeLocation;
use umsh_node::mac_command::{
    self, IdentityRequestFilters, MacCommand, PeerRepeatersRequestView, PeerRepeatersResponseView,
};
use umsh_node::meet::MeetMessage;

fn mac_command(input: &[u8]) {
    let Ok(command) = mac_command::parse(input) else {
        return;
    };
    match command {
        MacCommand::IdentityRequest { options, .. } => {
            let filters = IdentityRequestFilters::new(options);
            let _ = filters.nonce();
            let _ = filters.narrowed_by_hint();
            let _ = filters.hint_names_one_node();
        }
        MacCommand::PeerRepeatersRequest { options } => {
            let view = PeerRepeatersRequestView::new(options);
            let _ = (view.nonce(), view.cursor());
        }
        MacCommand::PeerRepeatersResponse { body } => {
            let view = PeerRepeatersResponseView::new(body);
            let _ = (view.nonce(), view.cursor(), view.total());
            // Walks forward or stops: a body this size has this many
            // entries at most.
            let mut entries = 0;
            for entry in view.entries() {
                entries += 1;
                assert!(entries <= body.len() + 1, "entries never ended");
                let _ = (entry.hint(), entry.name(), entry.rssi_snr());
                let _ = (entry.last_heard_min(), entry.location());
                let _ = entry.regions().count();
            }
        }
        MacCommand::RouteReport { body } => route_report(body),
        _ => {}
    }
    let mut out = [0u8; 1024];
    if let Ok(len) = mac_command::encode(&command, &mut out) {
        assert_eq!(mac_command::parse(&out[..len]), Ok(command));
    }
}

/// A Route Report's fields, read as the requester reads them. One whose
/// echo holds dynamic options alone is what a reporter writes, and
/// re-encoding it with room for everything gives back the same echo.
fn route_report(body: &[u8]) {
    let Some(report) = RouteReport::from_body(body) else {
        return;
    };
    let _ = (report.signal(), report.fhops(), report.partial());
    let _ = report.path_hop_count();
    let _ = report.echoed();
    if let Some(trace) = report.trace() {
        let _ = trace.entries().count();
        let _ = trace.complete_hints().map(Iterator::count);
    }
    let mut options = 0;
    for (number, _) in report.options() {
        options += 1;
        assert!(options <= body.len(), "echoed options never ended");
        if !OptionNumber::from(number).is_dynamic() {
            return;
        }
    }
    let copy = ReportedCopy {
        signal: report.signal(),
        fhops: report.fhops(),
        accepted: report.accepted(),
        options: report.echo(),
    };
    let mut out = vec![0u8; ROUTE_REPORT_FIXED_LEN + report.echo().len()];
    let len = copy.encode(&mut out).expect("room for the whole echo");
    let again = RouteReport::parse(&out[..len]).expect("an encoded report parses");
    assert_eq!(again.echo(), report.echo());
    assert_eq!(
        (
            again.signal(),
            again.fhops(),
            again.accepted(),
            again.partial()
        ),
        (report.signal(), report.fhops(), report.accepted(), false)
    );
}

fn identity(input: &[u8]) {
    let Ok(identity) = NodeIdentityPayload::from_bytes(input) else {
        return;
    };
    let mut out = [0u8; 1024];
    let Ok(len) = identity.encode(&mut out) else {
        return;
    };
    let again = NodeIdentityPayload::from_bytes(&out[..len]).expect("an encoded identity parses");
    assert_eq!(identity.role, again.role);
    assert_eq!(identity.capabilities, again.capabilities);
    assert_eq!(identity.signature, again.signature);
}

fn location(input: &[u8]) {
    let location = NodeLocation::from_bytes(input);
    let _ = location.precision();
    let _ = location.bounds();
    let _ = location.to_string();
    let again = NodeLocation::from_bytes(location.as_bytes());
    assert_eq!(location, again);
    let _ = location.clamped(input.first().copied().unwrap_or(0));
}

fn meet(input: &[u8]) {
    if let Ok(message) = MeetMessage::parse(input) {
        // `encode` writes a whole payload, payload-type byte first.
        let bytes = message.encode();
        assert_eq!(MeetMessage::parse(&bytes[1..]), Ok(message));
    }
}

pub fn run(data: &[u8]) {
    let Some((&kind, input)) = data.split_first() else {
        return;
    };
    match kind % 4 {
        0 => mac_command(input),
        1 => identity(input),
        2 => location(input),
        _ => meet(input),
    }
}
