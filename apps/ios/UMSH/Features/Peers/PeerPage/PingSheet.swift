import SwiftUI

/// One ping sent from a peer page, and how it ended.
struct PingRecord: Identifiable, Equatable {
    let id = UUID()
    let sentAt: Date
    let result: PeerPingResult
}

/// Ping a node and show what came back, the way the communicator does: a
/// sheet that sends on open, then the round trip, the path the reply took,
/// and how each leg of it was heard.
struct PingSheet: View {
    let peer: PeerSummary
    let actions: PeerActions
    let radioName: String?
    /// This visit's pings, newest first. Owned by the page, so closing and
    /// reopening the sheet keeps them.
    @Binding var history: [PingRecord]
    let browsing: RemotePeerBrowsing
    /// The route may have moved: a reply teaches one, a reset drops it.
    let onRouteChanged: () -> Void

    /// When the ping being waited on was sent.
    @State private var outstanding: Date?
    /// Names the ping being waited on. A newer ping cancels it, and the
    /// answer the canceled one gets back is then not this sheet's to show.
    @State private var waitID: UUID?
    /// Whether the wait has gone on long enough to offer pinging again.
    @State private var isWaitingLong = false
    @State private var latest: PingRecord?
    @State private var isResetting = false
    @State private var openedPeer: PeerSummary?
    @Environment(\.dismiss) private var dismiss
    @Environment(\.showTransientNotice) private var showTransientNotice

    var body: some View {
        NavigationStack {
            List {
                Section {
                    resultCard
                        .cardListRow()
                    Button {
                        Task { await send() }
                    } label: {
                        Text("Ping Again", comment: "Button: send another ping.")
                            .font(.headline)
                            .frame(maxWidth: .infinity, minHeight: 34)
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(actions.ping == nil || (outstanding != nil && !isWaitingLong))
                    .accessibilityIdentifier("ping.again")
                    .cardListRow()
                }
                Section {
                    TwoWayPathRail(
                        route: path,
                        peer: peer,
                        knownPeers: actions.knownPeers,
                        open: { openedPeer = $0 },
                        identifyRepeater: actions.identifyRepeater
                    )
                    .padding(.vertical, 4)
                    .accessibilityElement(children: .contain)
                    .accessibilityIdentifier("ping.path")
                } header: {
                    Text("Path", comment: "Section header: the way a ping went out and its reply came back.")
                } footer: {
                    if hasGuessedNames {
                        Text(RepeaterHintNaming.ambiguityNote)
                    }
                }
                if actions.resetRoute != nil {
                    Section {
                        Button(role: .destructive) {
                            Task { await resetRoute() }
                        } label: {
                            Label {
                                Text("Reset Route", comment: "Button: forget the learned route to this node.")
                            } icon: {
                                Image(systemName: "arrow.counterclockwise")
                            }
                        }
                        .disabled(isResetting)
                        .accessibilityIdentifier("ping.resetRoute")
                    }
                }
                if !earlier.isEmpty {
                    Section {
                        ForEach(earlier) { record in
                            LabeledContent {
                                AgeText(since: record.sentAt)
                            } label: {
                                earlierLabel(record.result)
                            }
                        }
                    } header: {
                        Text("Earlier", comment: "Section header: pings sent before the one shown.")
                    }
                }
            }
            .navigationTitle(Text("Ping", comment: "Title of the ping sheet. A noun."))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button {
                        dismiss()
                    } label: {
                        Text("Done", comment: "Closes a sheet.")
                    }
                }
            }
            .navigationDestination(item: $openedPeer) { peer in
                browsing.open(peer)
            }
        }
        .transientNoticePresenter()
        .task { await send() }
        .task(id: waitID) {
            // A reply over a short path is back well before this; past it,
            // the ping may have been lost, and a new one is worth offering
            // even though a long flood's reply could still be coming.
            isWaitingLong = false
            guard waitID != nil else { return }
            try? await Task.sleep(for: Self.sendAgainAfter)
            if !Task.isCancelled { isWaitingLong = true }
        }
    }

    /// How long a ping waits before a new one, replacing it, is offered.
    static let sendAgainAfter: Duration = .seconds(8)

    // MARK: Result

    @ViewBuilder
    private var resultCard: some View {
        HStack(spacing: 12) {
            if let outstanding {
                ProgressView()
                    .controlSize(.large)
                TimelineView(.periodic(from: outstanding, by: 0.1)) { context in
                    Text(verbatim: Self.secondsText(context.date.timeIntervalSince(outstanding)))
                        .font(.largeTitle.bold().monospacedDigit())
                        .foregroundStyle(.secondary)
                }
                Spacer()
            } else if let latest {
                switch latest.result {
                case let .reply(reply):
                    Self.replyMark(reply)
                        .font(.title)
                    if let milliseconds = reply.roundTripMilliseconds {
                        Text(verbatim: Self.secondsText(Double(milliseconds) / 1_000))
                            .font(.largeTitle.bold().monospacedDigit())
                    }
                    Spacer()
                    VStack(alignment: .trailing, spacing: 2) {
                        if let hops = Self.legHops(reply).out {
                            Self.hopCount(hops, .out)
                                .accessibilityIdentifier("ping.hops.out")
                        }
                        if let hops = reply.path.backHops {
                            Self.hopCount(hops, .back)
                                .accessibilityIdentifier("ping.hops.back")
                        }
                    }
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                case .canceled:
                    EmptyView()
                case .timedOut:
                    Image(systemName: "exclamationmark.circle.fill")
                        .font(.title)
                        .foregroundStyle(.orange)
                    Text("No reply", comment: "Ping result: nothing came back.")
                        .font(.title.bold())
                        .foregroundStyle(.orange)
                    Spacer()
                case let .unavailable(reason):
                    Image(systemName: "exclamationmark.triangle.fill")
                        .font(.title)
                        .foregroundStyle(.red)
                    Text(verbatim: reason)
                        .font(.headline)
                    Spacer()
                }
            }
        }
        .padding(16)
        .frame(maxWidth: .infinity, minHeight: 72, alignment: .leading)
        .background(
            Color(uiColor: .secondarySystemGroupedBackground),
            in: RoundedRectangle(cornerRadius: 12, style: .continuous)
        )
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("ping.result")
    }

    private func earlierLabel(_ result: PeerPingResult) -> some View {
        Group {
            switch result {
            case let .reply(reply):
                HStack(spacing: 6) {
                    if reply.viaRouteRetry {
                        Self.replyMark(reply)
                    }
                    if let text = Self.earlierText(reply) {
                        text
                    }
                }
                .accessibilityElement(children: .ignore)
                .accessibilityLabel(Self.earlierSpoken(reply))
            case .timedOut:
                Text("No reply", comment: "Ping result: nothing came back.")
                    .foregroundStyle(.orange)
            case .canceled:
                EmptyView()
            case let .unavailable(reason):
                Text(verbatim: reason)
                    .foregroundStyle(.secondary)
            }
        }
    }

    /// A reply's mark: a check, or—when only the Route Retry was
    /// answered—the retry arrows, since the first attempt failed one way or
    /// the other.
    @ViewBuilder
    static func replyMark(_ reply: PeerPingReply) -> some View {
        if reply.viaRouteRetry {
            Image(systemName: "arrow.triangle.2.circlepath.circle.fill")
                .foregroundStyle(.orange)
                .accessibilityLabel(Text("Answered on retry", comment: "Accessibility: a ping's first attempt failed and its retry was answered."))
        } else {
            Image(systemName: "checkmark.circle.fill")
                .foregroundStyle(.green)
        }
    }

    /// A round trip: "1.4 sec".
    static func secondsText(_ seconds: Double, locale: Locale = .current) -> String {
        Measurement(value: max(seconds, 0), unit: UnitDuration.seconds).formatted(
            .measurement(width: .abbreviated, numberFormatStyle: .number.precision(.fractionLength(1)))
            .locale(locale)
        )
    }

    /// One leg's hop count on the result card: a triangle the way it
    /// traveled, then "3 hops".
    static func hopCount(_ hops: Int, _ direction: PingRoute.Direction) -> some View {
        HStack(spacing: 4) {
            HopTriangle(direction: direction)
                .fill(TwoWayPathRail.color(direction))
                .frame(width: 11, height: 9)
            Text(verbatim: RoutePresentation.hopsText(hops))
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(hopsSpoken(hops, direction))
    }

    /// A leg's hop count as VoiceOver reads it: "3 hops out".
    static func hopsSpoken(_ hops: Int, _ direction: PingRoute.Direction, locale: Locale = .current) -> String {
        switch direction {
        case .out:
            String(
                localized: "\(hops) hops out",
                locale: locale,
                comment: "VoiceOver: how many radio hops a ping took on its way to the node. Has plural variants."
            )
        case .back:
            String(
                localized: "\(hops) hops back",
                locale: locale,
                comment: "VoiceOver: how many radio hops a ping's reply took on its way back. Has plural variants."
            )
        }
    }

    /// The hops each leg took, as far as they are known: the way out only
    /// when it was reported.
    static func legHops(_ reply: PeerPingReply) -> (out: Int?, back: Int?) {
        (reply.path.outReported ? reply.path.outHops : nil, reply.path.backHops)
    }

    /// An earlier reply: its round trip, then each known leg's hops beside
    /// its triangle. `nil` when there is nothing to show.
    static func earlierText(_ reply: PeerPingReply) -> Text? {
        let time = reply.roundTripMilliseconds.map { secondsText(Double($0) / 1_000) }
        let legs = legHops(reply)
        let outLeg = legs.out.map { (mark: legMark(.out), hops: $0) }
        let backLeg = legs.back.map { (mark: legMark(.back), hops: $0) }
        switch (time, outLeg, backLeg) {
        case let (time?, out?, back?):
            return Text(
                "\(time) \(out.mark)\(out.hops) \(back.mark)\(back.hops)",
                comment: "An earlier ping: its round trip, then the hops out beside a down triangle and the hops back beside an up triangle."
            )
        case let (nil, out?, back?):
            return Text(
                "\(out.mark)\(out.hops) \(back.mark)\(back.hops)",
                comment: "An earlier ping with no round trip: the hops out beside a down triangle, then the hops back beside an up triangle."
            )
        case let (time?, nil, leg?), let (time?, leg?, nil):
            return Text(
                "\(time) \(leg.mark)\(leg.hops)",
                comment: "An earlier ping with one leg's count: its round trip, then that leg's hops beside its triangle (down for the way out, up for the way back)."
            )
        case let (nil, nil, leg?), let (nil, leg?, nil):
            return Text(
                "\(leg.mark)\(leg.hops)",
                comment: "An earlier ping with only one leg's count and no round trip: that leg's hops beside its triangle (down for the way out, up for the way back)."
            )
        case let (time?, nil, nil):
            return Text(verbatim: time)
        case (nil, nil, nil):
            return nil
        }
    }

    /// A leg's triangle, inline in text.
    private static func legMark(_ direction: PingRoute.Direction) -> Text {
        let symbol = direction == .out ? "arrowtriangle.down.fill" : "arrowtriangle.up.fill"
        return Text(Image(systemName: symbol)).foregroundStyle(TwoWayPathRail.color(direction))
    }

    /// An earlier reply as VoiceOver reads it: "1.3 sec, 3 hops out, 3 hops
    /// back", led by "Answered on retry" when only the retry was answered.
    static func earlierSpoken(_ reply: PeerPingReply, locale: Locale = .current) -> String {
        var parts: [String] = []
        if reply.viaRouteRetry {
            parts.append(String(
                localized: "Answered on retry",
                locale: locale,
                comment: "Accessibility: a ping's first attempt failed and its retry was answered."
            ))
        }
        if let milliseconds = reply.roundTripMilliseconds {
            parts.append(secondsText(Double(milliseconds) / 1_000, locale: locale))
        }
        let legs = legHops(reply)
        if let out = legs.out {
            parts.append(hopsSpoken(out, .out, locale: locale))
        }
        if let back = legs.back {
            parts.append(hopsSpoken(back, .back, locale: locale))
        }
        return parts.formatted(.list(type: .and, width: .narrow).locale(locale))
    }

    // MARK: Path

    private var latestReply: PeerPingReply? {
        guard outstanding == nil, case let .reply(reply) = latest?.result else { return nil }
        return reply
    }

    private var path: PingRoute {
        if outstanding != nil { return .waiting() }
        switch latest?.result {
        case let .reply(reply): return reply.path
        case .timedOut: return .timedOut()
        case .canceled, .unavailable, nil: return .waiting()
        }
    }

    /// Whether any repeater either way was named by a guess from its hint.
    private var hasGuessedNames: Bool {
        guard let reply = latestReply else { return false }
        return reply.path.hints.contains { RepeaterHintNaming.match($0, among: actions.knownPeers) != nil }
    }

    /// Everything before the result on show.
    private var earlier: [PingRecord] {
        history.filter { $0.id != latest?.id || outstanding != nil }
    }

    // MARK: Actions

    /// Send a ping and wait for its answer. A ping still waiting is
    /// canceled by the new one, and its timer starts over.
    private func send() async {
        guard let ping = actions.ping else { return }
        let id = UUID()
        let sentAt = Date.now
        waitID = id
        outstanding = sentAt
        let result = await ping(peer)
        // Replaced by a newer ping, whose wait is the one on show.
        guard waitID == id else { return }
        let record = PingRecord(sentAt: sentAt, result: result)
        history.insert(record, at: 0)
        latest = record
        outstanding = nil
        waitID = nil
        // A reply is exactly what teaches the MAC a route.
        if case .reply = result { onRouteChanged() }
    }

    private func resetRoute() async {
        guard let resetRoute = actions.resetRoute, !isResetting else { return }
        isResetting = true
        defer { isResetting = false }
        let hadRoute = await resetRoute(peer)
        onRouteChanged()
        showTransientNotice(
            hadRoute
                ? LocalizedStringResource("Route reset", comment: "Brief notice after the learned route was forgotten.")
                : LocalizedStringResource("No route to reset", comment: "Brief notice when there was no learned route.")
        )
    }
}

