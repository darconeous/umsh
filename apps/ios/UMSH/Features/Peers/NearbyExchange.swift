import SwiftUI
import UMSHMobileCore

/// Add Peer's contact exchange (`app-meet.md`) as the views see it: where
/// it stands, and what they can do about it.
///
/// Deliberately not `Sendable`, like `PeerActions`: main-actor operations
/// owned by the app root, handed to views that also live on the main actor.
struct ContactExchange {
    var state: MobileMeetStateRecord?
    /// This phone's platform id, which its Hellos carry.
    var ownModel: UInt16
    /// The radio can carry this phone's traffic.
    var radioReady: Bool
    /// The peer the last exchange produced, recorded unsaved.
    var exchangedPeer: PeerSummary?
    /// Add Peer is showing with the app in the foreground, or no longer.
    var setWanted: (Bool) async -> Void
    /// A device on the radar was tapped: ask it, accept it, or withdraw
    /// this phone's ask, as `MeetGesture` decides from the live state.
    var tap: (UInt32) async -> Void
    /// Same (`true`) or Different.
    var confirm: (Bool) async -> Void
    /// Backs out of comparing codes and opens a fresh attempt; nothing once
    /// the comparison is over.
    var leaveComparison: () async -> Void
    /// A fresh attempt under a new key, once an attempt has ended; nothing
    /// otherwise.
    var openAgain: () async -> Void
}

/// Add Peer: Meet in Person above the other ways in, run as one exchange
/// for as long as the sheet shows. Once contacts cross, the sheet becomes
/// the new peer's page, unsaved.
struct AddPeerSheet<PeerPage: View>: View {
    let exchange: ContactExchange
    let inspectPeerIdentity: (String) async -> Result<MeshNodeURIPreview, MeshEngineError>
    let save: (MeshNodeURIPreview, PeerImportDetails, Bool) async -> Void
    var otherWays: AddPeerOtherWays = .unavailable
    /// Leaves Add Peer for the companion radio's page.
    var connectRadio: () -> Void = {}
    @ViewBuilder let peerPage: (PeerSummary) -> PeerPage

    @Environment(\.scenePhase) private var scenePhase
    @State private var handedOff: PeerSummary?
    @State private var destination: AddPeerDestination?
    /// The scanner or My Code is up over Add Peer.
    @State private var presentationCoversRadar = false

    var body: some View {
        NavigationStack {
            if let handedOff {
                peerPage(handedOff)
            } else {
                AddPeerView(
                    exchange: exchange,
                    otherWays: otherWays,
                    connectRadio: connectRadio,
                    open: { destination = $0 },
                    coversRadar: { presentationCoversRadar = $0 }
                )
                .navigationDestination(item: $destination) { destination in
                    switch destination {
                    case let .enterAddress(link):
                        NodeImportView(
                            inspectPeerIdentity: inspectPeerIdentity,
                            save: save,
                            initialInput: link,
                            isRoot: false
                        )
                    case let .peer(peer):
                        peerPage(peer)
                    case let .joinGroup(link):
                        GroupJoinView(actions: otherWays.groupActions, initialInput: link, isRoot: false)
                    }
                }
            }
        }
        .transientNoticePresenter()
        .onAppear { settle() }
        .onDisappear { Task { await exchange.setWanted(false) } }
        .onChange(of: scenePhase) { settle() }
        .onChange(of: radarCovered) { settle() }
        .onChange(of: exchange.exchangedPeer?.identity.canonicalAddress) {
            if let peer = exchange.exchangedPeer, handedOff == nil {
                handedOff = peer
                settle()
            }
        }
    }

    /// Something stands over the radar, so no one could see an ask or
    /// answer it: a page pushed from Add Peer, the scanner, or My Code.
    private var radarCovered: Bool {
        destination != nil || presentationCoversRadar
    }

    /// The meet runs only while its radar can be seen; covering the radar
    /// ends any attempt under way, and uncovering it opens a fresh one.
    private func settle() {
        let wanted = scenePhase == .active && handedOff == nil && !radarCovered
        Task { await exchange.setWanted(wanted) }
    }
}

/// Meet in Person: the radar of devices that have Add Peer open too, and
/// the line that says what to do next. Tapping a device is the whole
/// exchange's gesture; each device that asks bounces until it is tapped or
/// gives up. Why an attempt or this phone's ask ended shows here briefly;
/// after an attempt, the radar then reopens under a fresh key.
struct MeetInPersonSection: View {
    let exchange: ContactExchange
    let connectRadio: () -> Void
    /// The widest the radar may draw.
    var radarDiameter: CGFloat = MeetRadar.largestDiameter

    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    /// A tap's call is still running; another tap waits for it.
    @State private var isActing = false
    /// Why the last attempt or ask ended, while it shows.
    @State private var endingNotice: String?
    /// The ask ending last shown: the title that shows it is rebuilt when
    /// the layout changes, and the same ending is not shown twice.
    @State private var shownAskEnd: UInt32?

    /// How long an ending has to last before it is shown: backing out of
    /// the codes passes through a brief ending of its own on the way to a
    /// fresh attempt.
    private static let endingSettle: Duration = .milliseconds(400)
    /// How long the ending shows before the radar reopens.
    private static let endingShown: Duration = .seconds(3)
    /// Past this many devices, the radar gives way to a list.
    private static let radarCapacity = 6

    var body: some View {
        Section {
            if exchange.radioReady {
                if usesList {
                    title
                    MeetDeviceList(entries: entries, tap: tap)
                    caption
                } else {
                    VStack(spacing: 4) {
                        title
                        MeetRadar(
                            ownColor: exchange.state?.ownColorRgb,
                            ownModel: exchange.ownModel,
                            active: true,
                            entries: entries,
                            tap: tap,
                            maxDiameter: radarDiameter
                        )
                        .overlay(alignment: .top) { notice }
                        caption
                    }
                    .padding(.vertical, 12)
                }
            } else {
                VStack(spacing: 4) {
                    title
                    MeetRadar(ownColor: nil, ownModel: exchange.ownModel, active: false, entries: [], maxDiameter: radarDiameter)
                    Text("Connect a radio to meet in person.", comment: "Add Peer, under the radar while no radio carries this phone.")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                    Button(String(localized: "Connect Radio", comment: "Button: open the radio's settings to connect one."), action: connectRadio)
                        .buttonStyle(.borderedProminent)
                        .buttonBorderShape(.capsule)
                        .padding(.top, 8)
                        .accessibilityIdentifier("meet.connectRadio")
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 12)
            }
        }
    }

    /// The title, which every layout shows once, also carries the
    /// section's reactions: modifiers on the `Section` itself would be
    /// handed to each of its rows.
    private var title: some View {
        Text("Meet in Person", comment: "Title of Add Peer's radar: exchange contacts with someone nearby.")
            .font(.title3.weight(.bold))
            .frame(maxWidth: .infinity)
            .multilineTextAlignment(.center)
            .sensoryFeedback(.impact(weight: .medium), trigger: askerIDs) { old, new in
                !Set(new).isSubset(of: old)
            }
            .onChange(of: askerIDs) { old, new in
                let previous = Set(old)
                for asker in askers where !previous.contains(asker.id) {
                    Self.announce(asker)
                }
            }
            .task(id: EndingTrigger(reason: endedReason, acting: isActing)) { await showEnding() }
            .task(id: exchange.state?.askEnded?.seq) { await showAskEnding() }
    }

    private var caption: some View {
        Text(captionText)
            .font(.subheadline)
            .foregroundStyle(.secondary)
            .multilineTextAlignment(.center)
            .frame(maxWidth: .infinity)
            .accessibilityIdentifier("meet.caption")
    }

    @ViewBuilder
    private var notice: some View {
        if let endingNotice {
            Text(verbatim: endingNotice)
                .font(.subheadline.weight(.semibold))
                .padding(.horizontal, 16)
                .padding(.vertical, 10)
                .background(.regularMaterial, in: Capsule())
                .shadow(color: .black.opacity(0.15), radius: 8, y: 2)
                .transition(.opacity.combined(with: .scale(scale: 0.9)))
                .accessibilityIdentifier("meet.ending")
        }
    }

    private var entries: [MeetRadarEntry] {
        MeetRadarContent.entries(for: exchange.state)
    }

    private var captionText: AttributedString {
        if usesList, let endingNotice { return AttributedString(endingNotice) }
        return MeetRadarContent.caption(for: entries, reduceMotion: reduceMotion)
    }

    private var usesList: Bool {
        dynamicTypeSize.isAccessibilitySize || entries.count > Self.radarCapacity
    }

    /// The devices asking this phone, as the radar draws them.
    private var askers: [MeetRadarEntry] {
        entries.filter { $0.role == .asking }
    }

    private var askerIDs: [UInt32] {
        askers.map(\.id)
    }

    /// Tells VoiceOver that a device has just asked. A device turned down
    /// is not heard from again: the core answers its later asks itself.
    private static func announce(_ asker: MeetRadarEntry) {
        let announcement = if let name = asker.knownName {
            String(
                localized: "\(name) wants to exchange",
                comment: "VoiceOver announcement on Add Peer: a nearby device asked to exchange contacts; the placeholder is its model, such as T-Deck."
            )
        } else {
            String(
                localized: "A device wants to exchange",
                comment: "VoiceOver announcement on Add Peer: a nearby device of a model this app does not know asked to exchange contacts."
            )
        }
        AccessibilityNotification.Announcement(announcement).post()
    }

    private var endedReason: MobileMeetEnd? {
        if case let .ended(reason) = exchange.state?.exchange { reason } else { nil }
    }

    private func tap(_ device: UInt32) {
        guard !isActing else { return }
        isActing = true
        Task {
            await exchange.tap(device)
            isActing = false
        }
    }

    /// An attempt that stays ended shows why over the radar, then the radar
    /// reopens under a fresh key. The task restarts whenever the state
    /// leaves the ending, which takes the notice down with it. Nothing
    /// shows while a tap's call runs; the task runs again once it is done,
    /// in case the ending stayed.
    private func showEnding() async {
        guard let reason = endedReason, !isActing else {
            withAnimation { endingNotice = nil }
            return
        }
        try? await Task.sleep(for: Self.endingSettle)
        guard !Task.isCancelled else { return }
        let text = MeetRadarContent.endingNotice(reason, device: exchange.state?.device)
        AccessibilityNotification.Announcement(text).post()
        withAnimation { endingNotice = text }
        try? await Task.sleep(for: Self.endingShown)
        guard !Task.isCancelled else { return }
        withAnimation { endingNotice = nil }
        await exchange.openAgain()
    }

    /// An ask of this phone's that ended without an attempt beginning shows
    /// why over the radar. The session goes on, so nothing reopens. Each
    /// ending carries a new `seq`, which restarts the task; one already
    /// shown is only taken down, if a rebuilt title cut its showing short.
    private func showAskEnding() async {
        guard let ended = exchange.state?.askEnded else { return }
        let text = MeetRadarContent.endingNotice(ended.reason, device: ended.device)
        if ended.seq != shownAskEnd {
            shownAskEnd = ended.seq
            AccessibilityNotification.Announcement(text).post()
            withAnimation { endingNotice = text }
        } else if endingNotice != text {
            return
        }
        try? await Task.sleep(for: Self.endingShown)
        guard !Task.isCancelled, endingNotice == text else { return }
        withAnimation { endingNotice = nil }
    }
}

/// What restarts the ending notice: the ending itself, and a tap's calls
/// starting or finishing.
private struct EndingTrigger: Hashable {
    let reason: MobileMeetEnd?
    let acting: Bool
}

extension MobileMeetExchange {
    /// Both holders are comparing codes.
    var isComparing: Bool {
        if case .comparing = self { true } else { false }
    }
}
