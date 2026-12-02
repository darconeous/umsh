import Foundation
import OSLog
import UMSHMobileCore

extension AppRuntime {
    // MARK: - Contact exchange

    /// Add Peer's contact exchange, for the views.
    var contactExchange: ContactExchange {
        ContactExchange(
            state: meet,
            ownModel: AppCoreHost.platformModel,
            radioReady: radioSnapshot.carriesThisPhone,
            exchangedPeer: exchangedPeer,
            setWanted: setMeetWanted,
            tap: tapMeetDevice(_:),
            confirm: confirmCode(same:),
            leaveComparison: leaveCodeComparison,
            openAgain: openMeetAgain
        )
    }

    /// Add Peer appeared or went, or the app came to or left the
    /// foreground with it showing. The core opens the exchange whenever the
    /// radio can carry it and closes it otherwise.
    func setMeetWanted(_ wanted: Bool) async {
        guard wanted != meetWanted else { return }
        meetWanted = wanted
        if !wanted {
            exchangedPeer = nil
        }
        do {
            try await core?.setMeetWanted(wanted: wanted)
        } catch {
            Self.logger.debug("Meet not settled: \(String(describing: error), privacy: .public)")
        }
    }

    /// A device on Add Peer's radar was tapped. What that does depends on
    /// the live state, not the one the radar was drawn from: by the time
    /// the tap lands, the device may have stopped asking.
    ///
    /// Turning one attempt down to ask another device takes two calls.
    /// Each waits for the core to open again under a fresh key before it
    /// returns, so the ask that follows finds the exchange idle.
    func tapMeetDevice(_ device: UInt32) async {
        guard let exchange = meet?.exchange else { return }
        switch MeetGesture.forTap(on: device, while: exchange) {
        case let .ask(device):
            await askToExchange(device: device)
        case .cancel:
            await backOutOfExchange()
        case let .cancelAndAsk(device):
            await backOutOfExchange()
            await askToExchange(device: device)
        case .accept:
            await answerExchange(accept: true)
        case let .declineAndAsk(device):
            await answerExchange(accept: false)
            await askToExchange(device: device)
        case .ignore:
            break
        }
    }

    func askToExchange(device: UInt32) async {
        _ = try? await core?.askToExchange(device: device)
    }

    /// Answers the device that asked; on Not now the core opens again under
    /// a new key. Checks that a device is still asking: the question can
    /// have gone by the time a tap lands.
    func answerExchange(accept: Bool) async {
        guard meet?.exchange.askedBy != nil else { return }
        try? await core?.answerExchange(accept: accept)
    }

    func confirmCode(same: Bool) async {
        try? await core?.confirmCode(same: same)
    }

    /// Ends the attempt under way; the core opens a fresh one. Like
    /// answering, it checks the live state: the screen it backs out of can
    /// be leaving because the attempt is already over.
    func backOutOfExchange() async {
        guard meet?.exchange.isUnderWay == true else { return }
        try? await core?.backOutOfExchange()
    }

    /// The code screen was left while the codes were up: the attempt ends
    /// and a fresh one opens. Nothing once the comparison is over, since the
    /// screen also goes when the attempt ends on its own.
    func leaveCodeComparison() async {
        guard meet?.exchange.isComparing == true else { return }
        try? await core?.backOutOfExchange()
    }

    /// After an attempt ended and the radar said why: the core counts an
    /// ended attempt as one to back out of, and backing out opens a fresh
    /// one. Nothing once the state has moved on, so a late call cannot
    /// cancel an attempt that started since.
    func openMeetAgain() async {
        guard case .ended = meet?.exchange else { return }
        exchangedPeer = nil
        try? await core?.backOutOfExchange()
    }
}
