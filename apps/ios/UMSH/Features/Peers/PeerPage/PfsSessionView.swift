import Foundation
import SwiftUI
import UMSHMobileCore

/// A peer's PFS session as this phone knows it: where it stands, how long it
/// has left and who asked for it, how the last one ended, any retired session
/// kept, and the one thing to do about it.
struct PfsSessionView: View {
    let peer: PeerSummary
    let actions: PeerActions
    /// Whether the radio can carry a request or an end now.
    let canAct: Bool

    @State private var isActing = false
    @State private var failure: FailureNotice?

    private var session: MobilePfsSessionRecord? {
        actions.pfsSessions[peer.identity.canonicalAddress]
    }

    private var phase: MobilePfsPhase { session?.phase ?? .none }

    var body: some View {
        List {
            Section {
                LabeledContent {
                    PfsPresentation.status(phase)
                } label: {
                    Text("Status", comment: "Row label on the PFS session page: where the session stands.")
                }
                .accessibilityIdentifier("pfs.status")
                if phase == .active {
                    if let endsAt = session?.endsAtMs {
                        LabeledContent {
                            PfsPresentation.remaining(until: endsAt)
                        } label: {
                            Text("Ends In", comment: "Row label on the PFS session page: how long the session has left.")
                        }
                    }
                    LabeledContent {
                        if session?.startedHere == true {
                            Text("You", comment: "Started By value: this phone asked for the PFS session.")
                        } else {
                            Text(verbatim: peer.displayName)
                        }
                    } label: {
                        Text("Started By", comment: "Row label on the PFS session page: who asked for the session.")
                    }
                } else if let last = session?.last {
                    LabeledContent {
                        outcome(last)
                    } label: {
                        if PfsPresentation.isAttempt(last) {
                            Text("Last Attempt", comment: "Row label on the PFS session page: how this phone's last request for a session failed.")
                        } else {
                            Text("Last Session", comment: "Row label on the PFS session page: how the last session ended.")
                        }
                    }
                    .accessibilityIdentifier("pfs.last")
                }
                if phase == .none, let retiredEnds = session?.retiredEndsAtMs {
                    LabeledContent {
                        if session?.retiredClosing == true {
                            Text("Closing…", comment: "Retired Session value: the session is being ended, awaiting the peer's acknowledgment.")
                        } else {
                            PfsPresentation.remaining(until: retiredEnds)
                        }
                    } label: {
                        Text("Retired Session", comment: "Row label on the PFS session page: a session lost to a restart or ended and not yet acknowledged, kept until it ends.")
                    }
                    .accessibilityIdentifier("pfs.retired")
                }
            }
            Section {
                action
                    .disabled(!canAct || isActing)
            }
        }
        .navigationTitle(Text("PFS Session", comment: "Title of the page showing a peer's PFS session. PFS is an acronym and is not translated."))
        .navigationBarTitleDisplayMode(.inline)
        .failureAlert($failure)
    }

    @ViewBuilder
    private var action: some View {
        switch phase {
        case .none:
            Button {
                act(actions.startPfs)
            } label: {
                Text("Start Session", comment: "Button: ask the peer for a PFS session now.")
            }
            .accessibilityIdentifier("pfs.start")
        case .starting where session?.startedHere == true:
            Button(role: .destructive) {
                act(actions.endPfs)
            } label: {
                Text("Cancel", comment: "Button: withdraw this phone's request for a PFS session.")
            }
            .accessibilityIdentifier("pfs.cancel")
        case .starting, .active:
            Button(role: .destructive) {
                act(actions.endPfs)
            } label: {
                Text("End Session", comment: "Button: end the PFS session with the peer.")
            }
            .accessibilityIdentifier("pfs.end")
        }
    }

    private func outcome(_ last: MobilePfsOutcome) -> Text {
        switch last {
        case .expired:
            Text("Expired", comment: "Last Session value: the PFS session ran out its lifetime.")
        case .endedHere:
            Text("Ended by You", comment: "Last Session value: this phone ended the PFS session.")
        case .endedByPeer:
            Text("Ended by \(peer.displayName)", comment: "Last Session value: the peer, named, ended the PFS session.")
        case .noResponse:
            Text("No Response", comment: "Last Session or Last Attempt value: the peer did not answer.")
        case .tooMany:
            Text("Too Many Sessions", comment: "Last Attempt value: no room for another PFS session.")
        case .notSent:
            Text("Couldn't Send", comment: "Last Attempt value: the request could not go out.")
        case .failed:
            Text("Failed", comment: "Last Attempt value: the request failed for another reason.")
        }
    }

    private func act(_ command: ((PeerSummary) async throws -> Void)?) {
        guard let command, !isActing else { return }
        isActing = true
        Task {
            defer { isActing = false }
            await $failure.attempt(String(localized: "Not Changed", comment: "Alert title: a setting on a peer or conversation could not be changed.")) {
                try await command(peer)
            }
        }
    }
}

/// How a PFS session reads, wherever it is shown.
enum PfsPresentation {
    static func status(_ phase: MobilePfsPhase) -> Text {
        switch phase {
        case .none:
            Text("None", comment: "PFS session status: no session.")
        case .starting:
            Text("Starting…", comment: "PFS session status: a session is being set up.")
        case .active:
            Text("Active", comment: "PFS session status: a session is held.")
        }
    }

    /// Whether `outcome` says how a request failed, not how a session ended.
    static func isAttempt(_ outcome: MobilePfsOutcome) -> Bool {
        switch outcome {
        case .noResponse, .tooMany, .notSent, .failed: true
        case .expired, .endedHere, .endedByPeer: false
        }
    }

    /// The time left until `endsAtMs` (Unix milliseconds), counting down in
    /// whole minutes.
    static func remaining(until endsAtMs: UInt64) -> some View {
        let end = Date(timeIntervalSince1970: TimeInterval(endsAtMs) / 1000)
        return TimelineView(.periodic(from: .now, by: 15)) { context in
            let seconds = max(0, end.timeIntervalSince(context.date))
            Text(
                Duration.seconds(seconds).formatted(
                    .units(
                        allowed: [.hours, .minutes],
                        width: .abbreviated,
                        fractionalPart: .hide(rounded: .up)
                    )
                )
            )
        }
    }
}
