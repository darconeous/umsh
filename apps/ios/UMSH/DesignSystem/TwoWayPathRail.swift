import SwiftUI

/// Both ways a ping crossed, drawn on two fixed rails: the way out travels
/// down the leading one and the way back up the trailing one. Each stop is a
/// row, its name tied to the rail of each way that passed it: centered when
/// both did, beside the one rail when only one way did. Each hop is a
/// triangle pointing the way it traveled, in the gap just before the stop
/// that heard it, with that reading beside it.
///
/// A repeater named by a guess opens that node's page; one that names no
/// known node offers to ask who it is, when the route to it is known.
struct TwoWayPathRail: View {
    let route: PingRoute
    let peer: PeerSummary
    /// The nodes a repeater hint is matched against.
    let knownPeers: [PeerSummary]
    /// Opens a named repeater's page. `nil` leaves those rows inert.
    var open: ((PeerSummary) -> Void)? = nil
    /// Asks the node behind a hint to identify itself, given the hint and the
    /// repeaters ahead of it. `nil` hides the control.
    var identifyRepeater: ((Data, [Data]) async throws -> Void)? = nil

    @ScaledMetric(relativeTo: .caption) private var railWidth: CGFloat = 24
    /// The tie between a one-way row's dot and its name.
    @ScaledMetric(relativeTo: .caption) private var oneWayTie: CGFloat = 14

    var body: some View {
        VStack(spacing: 0) {
            header
                .padding(.bottom, 8)
            ForEach(route.rows.indices, id: \.self) { index in
                if index > 0 {
                    gap(index)
                }
                row(index)
            }
        }
    }

    // MARK: Header

    private var header: some View {
        HStack {
            HStack(spacing: 4) {
                HopTriangle(direction: .out)
                    .fill(Self.color(.out))
                    .frame(width: 12, height: 10)
                Text(LocalizedStringResource(
                    "ping.path.column.out",
                    defaultValue: "Out",
                    comment: "Column label on a ping's path: the way the ping traveled to the node. A direction of travel."
                ))
            }
            .foregroundStyle(Self.color(.out))
            Spacer()
            HStack(spacing: 4) {
                Text(LocalizedStringResource(
                    "ping.path.column.back",
                    defaultValue: "Back",
                    comment: "Column label on a ping's path: the way the reply traveled back. A direction of travel, not a navigation button."
                ))
                HopTriangle(direction: .back)
                    .fill(Self.color(.back))
                    .frame(width: 12, height: 10)
            }
            .foregroundStyle(Self.color(.back))
        }
        .font(.subheadline.weight(.semibold))
        .accessibilityHidden(true)
    }

    // MARK: Rows

    @ViewBuilder
    private func row(_ index: Int) -> some View {
        let row = route.rows[index]
        let named = namedPeer(row)
        // Until an answer is in, the dots stand bare: nothing says which way
        // passed which stop.
        let answered = route.answer == .answered
        let side = answered ? row.oneWay : nil
        let content = VStack(spacing: 0) {
            HStack(spacing: 0) {
                railCell(.out, row: index)
                switch side {
                case .out:
                    tie(true, inset: 0)
                        .frame(width: oneWayTie)
                    stopTitle(row, named: named, beside: .out)
                        .padding(.leading, 6)
                        .layoutPriority(1)
                    Spacer(minLength: 8)
                case .back:
                    Spacer(minLength: 8)
                    stopTitle(row, named: named, beside: .back)
                        .padding(.trailing, 6)
                        .layoutPriority(1)
                    tie(true, inset: 0)
                        .frame(width: oneWayTie)
                case nil:
                    tie(answered && row.out)
                    stopTitle(row, named: named)
                        .layoutPriority(1)
                    tie(answered && row.back)
                }
                railCell(.back, row: index)
            }
            .fixedSize(horizontal: false, vertical: true)
            // Beside a rail the hint rides on the name's line instead.
            if side == nil, case let .repeater(hint) = row.stop, named != nil {
                HStack(spacing: 0) {
                    railThrough(.out, gap: index + 1)
                    Text(verbatim: hint.text)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity)
                    railThrough(.back, gap: index + 1)
                }
                .fixedSize(horizontal: false, vertical: true)
            }
        }
        if let named, let open {
            Button {
                open(named)
            } label: {
                content.contentShape(Rectangle())
            }
            .buttonStyle(.plain)
        } else {
            content
                .accessibilityElement(children: .contain)
        }
    }

    /// A stop's name. `beside` marks a one-way repeater's: its text aligned
    /// toward that way's rail, its hint on the name's line.
    @ViewBuilder
    private func stopTitle(
        _ row: PingRoute.Row,
        named: PeerSummary?,
        beside: PingRoute.Direction? = nil
    ) -> some View {
        switch row.stop {
        case .phone:
            Text("This phone", comment: "The first node on a drawn path: the phone the user holds.")
                .font(.body.weight(.semibold))
                .multilineTextAlignment(.center)
                .padding(.vertical, 4)
        case .peer:
            Text(verbatim: peer.displayName)
                .font(.body.weight(.semibold))
                .multilineTextAlignment(.center)
                .padding(.vertical, 4)
        case let .repeater(hint):
            HStack(alignment: beside != nil && named != nil ? .firstTextBaseline : .center, spacing: 4) {
                if let named {
                    Text(verbatim: named.displayName)
                        .multilineTextAlignment(Self.alignment(beside))
                    if beside != nil {
                        Text(verbatim: hint.text)
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                    if open != nil {
                        Image(systemName: "chevron.forward")
                            .font(.footnote.weight(.semibold))
                            .foregroundStyle(.tertiary)
                            .accessibilityHidden(true)
                    }
                } else {
                    Text(verbatim: hint.text)
                        .accessibilityLabel(Text(
                            "Repeater hint \(hint.text)",
                            comment: "A repeater known only by the short hint a route carries. The placeholder is the hint, such as 7N*."
                        ))
                    if let identifyRepeater, let lookupRoute = row.lookupRoute {
                        HintDiscoveryButton {
                            try await identifyRepeater(hint.bytes, lookupRoute.map(\.bytes))
                        }
                    }
                }
            }
            .font(.subheadline)
            .padding(.vertical, 4)
        }
    }

    private static func alignment(_ beside: PingRoute.Direction?) -> TextAlignment {
        switch beside {
        case nil: .center
        case .out: .leading
        case .back: .trailing
        }
    }

    /// The faint line from a rail's dot to the name, when that way passed
    /// the stop, `inset` short of each end.
    private func tie(_ tied: Bool, inset: CGFloat = 6) -> some View {
        Canvas { context, size in
            guard tied, size.width > inset * 2 else { return }
            let y = size.height / 2
            var path = Path()
            path.move(to: CGPoint(x: inset, y: y))
            path.addLine(to: CGPoint(x: size.width - inset, y: y))
            context.stroke(path, with: .color(Color(uiColor: .separator)), lineWidth: 1)
        }
        .frame(minWidth: 12, maxWidth: .infinity, maxHeight: .infinity)
        .accessibilityHidden(true)
    }

    // MARK: Gaps

    @ViewBuilder
    private func gap(_ index: Int) -> some View {
        let out = route.hop(.out, inGap: index)
        let back = route.hop(.back, inGap: index)
        let isBroken = route.answer == .timedOut && index == 1
        let hasMark = route.unreportedMarkGap == index
        let outLost = route.lostLabelGap(.out) == index ? route.outLost : nil
        let backLost = route.lostLabelGap(.back) == index ? route.backLost : nil
        HStack(spacing: 0) {
            side(.out, gap: index, hop: out, lost: outLost, showsUnreported: hasMark)
            if isBroken {
                Image(systemName: "xmark")
                    .font(.body.weight(.bold))
                    .foregroundStyle(.red)
                    .frame(width: 24, height: 24)
                    .background(Circle().fill(Color(uiColor: .secondarySystemGroupedBackground)))
                    .accessibilityLabel(Text("No path", comment: "VoiceOver label for the X on a ping that got no reply."))
            }
            side(.back, gap: index, hop: back, lost: backLost, showsUnreported: false)
        }
        .frame(minHeight: gapMinHeight(hasHop: out != nil || back != nil || hasMark || outLost != nil || backLost != nil))
        .fixedSize(horizontal: false, vertical: true)
    }

    private func gapMinHeight(hasHop: Bool) -> CGFloat {
        switch route.answer {
        case .waiting, .timedOut: 72
        case .answered: hasHop ? railWidth * 1.4 : 10
        }
    }

    /// One way's half of a gap: its rail, and the hop or lost stretch beside
    /// it.
    @ViewBuilder
    private func side(
        _ direction: PingRoute.Direction,
        gap: Int,
        hop: PingRoute.Hop?,
        lost: PingRoute.Lost?,
        showsUnreported: Bool
    ) -> some View {
        let alignment: Alignment = direction == .out ? .leading : .trailing
        let rail = railThrough(direction, gap: gap, hop: hop, unreported: showsUnreported)
        let beside = VStack(alignment: direction == .out ? .leading : .trailing, spacing: 2) {
            if let hop {
                reading(hop, direction: direction)
            }
            if let lost {
                lostText(lost)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(direction == .out ? .leading : .trailing)
            }
        }
        .padding(.horizontal, 4)
        let content = HStack(spacing: 0) {
            if direction == .out {
                rail
                beside
            } else {
                beside
                rail
            }
        }
        .frame(maxWidth: .infinity, alignment: alignment)
        // A side with something beside its rail takes the room it needs
        // before an empty one.
        .layoutPriority(hop != nil || lost != nil ? 1 : 0)
        if let hop {
            content
                .accessibilityElement(children: .ignore)
                .accessibilityLabel(Self.spokenHop(hop, heardBy: stopName(hop.heardBy)))
                .accessibilityIdentifier(Self.hopIdentifier(hop))
        } else if let lost {
            content
                .accessibilityElement(children: .ignore)
                .accessibilityLabel(lostText(lost))
                .accessibilityIdentifier(direction == .out ? "ping.lost.out" : "ping.lost.back")
        } else if showsUnreported {
            content
                .accessibilityElement(children: .ignore)
                .accessibilityLabel(Self.unreportedText)
                .accessibilityIdentifier("ping.out.unreported")
        } else {
            content
                .accessibilityHidden(true)
        }
    }

    @ViewBuilder
    private func reading(_ hop: PingRoute.Hop, direction: PingRoute.Direction) -> some View {
        switch hop.reading {
        case let .heard(signal):
            if let rssi = signal.rssiDBm {
                HStack(spacing: 4) {
                    if direction == .out { bars(signal) }
                    Text(verbatim: SignalPresentation.rssiText(rssi))
                        .font(.caption.weight(.medium))
                    if direction == .back { bars(signal) }
                }
            }
            if let snr = signal.signalToNoiseCentibels {
                Text(verbatim: SignalPresentation.snrText(SignalPresentation.decibels(centibels: snr)))
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
        case .bridged:
            HStack(spacing: 4) {
                if direction == .out { linkGlyph }
                Text("Bridged", comment: "A path leg that crossed a non-radio link, so it has no signal reading.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                if direction == .back { linkGlyph }
            }
        case .none:
            EmptyView()
        }
    }

    private var linkGlyph: some View {
        Image(systemName: "link")
            .font(.caption)
            .foregroundStyle(.secondary)
    }

    @ViewBuilder
    private func bars(_ signal: MeshLegSignal) -> some View {
        if let bars = SignalPresentation.bars(
            rssiDBm: signal.rssiDBm,
            snrDecibels: signal.signalToNoiseCentibels.map(SignalPresentation.decibels(centibels:))
        ) {
            Image(systemName: "cellularbars", variableValue: Double(bars) / 4)
                .font(.caption2)
                .foregroundStyle(.green)
        }
    }

    private func lostText(_ lost: PingRoute.Lost) -> Text {
        if let unnamed = lost.unnamed {
            Text(verbatim: RoutePresentation.unnamedRepeatersText(unnamed))
        } else {
            Text("Unknown path", comment: "A stretch of a reply's path that nobody traced or counted.")
        }
    }

    static var unreportedText: Text {
        Text("Way out not reported", comment: "VoiceOver label for the question mark on a ping's path: the node did not say how the ping reached it.")
    }

    // MARK: Rails

    /// A rail through a stop's row: the gap above's style over the dot, the
    /// gap below's under it.
    private func railCell(_ direction: PingRoute.Direction, row index: Int) -> some View {
        let isFirst = index == 0
        let isLast = index == route.rows.count - 1
        let above = isFirst ? nil : route.railStyle(direction, gap: index)
        let below = isLast ? nil : route.railStyle(direction, gap: index + 1)
        let tied = route.rows[index].isTied(direction)
        let color = Self.color(direction)
        return Canvas { context, size in
            let x = size.width / 2
            let y = size.height / 2
            if let above {
                Self.strokeRail(&context, from: CGPoint(x: x, y: 0), to: CGPoint(x: x, y: y), style: above, color: color)
            }
            if let below {
                Self.strokeRail(&context, from: CGPoint(x: x, y: y), to: CGPoint(x: x, y: size.height), style: below, color: color)
            }
            if tied {
                let dotColor = (above ?? below) == .unknown && (below ?? above) == .unknown ? Self.unknownColor : color
                let radius: CGFloat = 4
                context.fill(
                    Path(ellipseIn: CGRect(x: x - radius, y: y - radius, width: radius * 2, height: radius * 2)),
                    with: .color(dotColor)
                )
            }
        }
        .frame(width: railWidth)
        .frame(maxHeight: .infinity)
        .accessibilityHidden(true)
    }

    /// A rail through a gap, or the stretch under a stop's name, with the
    /// gap's hop or the way out's question mark on it.
    private func railThrough(
        _ direction: PingRoute.Direction,
        gap: Int,
        hop: PingRoute.Hop? = nil,
        unreported: Bool = false
    ) -> some View {
        let style = gap < route.rows.count ? route.railStyle(direction, gap: gap) : nil
        let color = Self.color(direction)
        let background = Color(uiColor: .secondarySystemGroupedBackground)
        let width = railWidth
        return Canvas { context, size in
            let x = size.width / 2
            let y = size.height / 2
            if let style {
                Self.strokeRail(&context, from: CGPoint(x: x, y: 0), to: CGPoint(x: x, y: size.height), style: style, color: color)
            }
            if let hop {
                let w = width * 0.8
                let h = width * 0.75
                let rect = CGRect(x: x - w / 2, y: y - h / 2, width: w, height: h)
                context.fill(HopTriangle(direction: hop.direction).path(in: rect), with: .color(color))
                if let number = hop.number {
                    // The number sits in the wide end, where there is room.
                    let center = CGPoint(x: x, y: hop.direction == .out ? y - h * 0.12 : y + h * 0.12)
                    context.draw(
                        Text(verbatim: number.formatted())
                            .font(.system(size: width * 0.4, weight: .bold))
                            .foregroundStyle(.white),
                        at: center
                    )
                }
            }
            if unreported {
                let radius = width * 0.36
                let circle = Path(ellipseIn: CGRect(x: x - radius, y: y - radius, width: radius * 2, height: radius * 2))
                context.fill(circle, with: .color(background))
                context.stroke(circle, with: .color(Self.unknownColor), lineWidth: 1.2)
                context.draw(
                    Text(verbatim: "?")
                        .font(.system(size: width * 0.42, weight: .semibold))
                        .foregroundStyle(Self.unknownColor),
                    at: CGPoint(x: x, y: y)
                )
            }
        }
        .frame(width: railWidth)
        .frame(maxHeight: .infinity)
        .environment(\.layoutDirection, .leftToRight)
        .accessibilityHidden(true)
    }

    private static func strokeRail(
        _ context: inout GraphicsContext,
        from start: CGPoint,
        to end: CGPoint,
        style: PingRoute.RailStyle,
        color: Color
    ) {
        var path = Path()
        path.move(to: start)
        path.addLine(to: end)
        let stroke: StrokeStyle = switch style {
        case .solid: StrokeStyle(lineWidth: 2.5, lineCap: .butt)
        case .lost, .unknown: StrokeStyle(lineWidth: 2, lineCap: .round, dash: [0.1, 5])
        }
        context.stroke(path, with: .color(style == .unknown ? unknownColor : color), style: stroke)
    }

    // MARK: Names

    private func namedPeer(_ row: PingRoute.Row) -> PeerSummary? {
        guard case let .repeater(hint) = row.stop else { return nil }
        return RepeaterHintNaming.match(hint, among: knownPeers)
    }

    /// A stop as VoiceOver names it.
    private func stopName(_ index: Int) -> String {
        let stop = route.rows.indices.contains(index) ? route.rows[index].stop : nil
        return switch stop {
        case .phone, nil:
            String(localized: "This phone", comment: "The first node on a drawn path: the phone the user holds.")
        case let .repeater(hint):
            RepeaterHintNaming.label(hint, among: knownPeers)
        case .peer:
            peer.displayName
        }
    }

    // MARK: Spoken

    /// A hop as VoiceOver reads it: "Out, hop 2, heard by Spencer Butte.
    /// −110 dBm · SNR −4.0 dB".
    static func spokenHop(_ hop: PingRoute.Hop, heardBy name: String, locale: Locale = .current) -> String {
        let reading = spokenReading(hop.reading, locale: locale)
        return switch (hop.direction, hop.number) {
        case let (.out, number?):
            String(
                localized: "Out, hop \(number), heard by \(name). \(reading)",
                locale: locale,
                comment: "VoiceOver: one hop of a ping on its way to the node. The placeholders are the hop's number, the stop that heard it, then how it was heard."
            )
        case (.out, nil):
            String(
                localized: "Out, heard by \(name). \(reading)",
                locale: locale,
                comment: "VoiceOver: one hop of a ping on its way to the node, its number unknown. The placeholders are the stop that heard it, then how it was heard."
            )
        case let (.back, number?):
            String(
                localized: "Back, hop \(number), heard by \(name). \(reading)",
                locale: locale,
                comment: "VoiceOver: one hop of a ping's reply on its way back. The placeholders are the hop's number, the stop that heard it, then how it was heard."
            )
        case (.back, nil):
            String(
                localized: "Back, heard by \(name). \(reading)",
                locale: locale,
                comment: "VoiceOver: one hop of a ping's reply on its way back, its number unknown. The placeholders are the stop that heard it, then how it was heard."
            )
        }
    }

    private static func spokenReading(_ reading: PingRoute.Reading, locale: Locale) -> String {
        switch reading {
        case let .heard(signal):
            SignalPresentation.readingText(
                rssiDBm: signal.rssiDBm,
                snrCentibels: signal.signalToNoiseCentibels,
                locale: locale
            ) ?? noReading(locale)
        case .bridged:
            String(
                localized: "Bridged",
                locale: locale,
                comment: "A path leg that crossed a non-radio link, so it has no signal reading."
            )
        case .none:
            noReading(locale)
        }
    }

    private static func noReading(_ locale: Locale) -> String {
        String(localized: "No reading", locale: locale, comment: "VoiceOver: a hop on a ping's path whose signal was not recorded.")
    }

    static func hopIdentifier(_ hop: PingRoute.Hop) -> String {
        let direction = hop.direction == .out ? "out" : "back"
        return "ping.hop.\(direction).\(hop.number.map(String.init) ?? "row\(hop.heardBy)")"
    }

    // MARK: Colors

    static func color(_ direction: PingRoute.Direction) -> Color {
        switch direction {
        case .out:
            .blue
        case .back:
            Color(uiColor: UIColor { traits in
                traits.userInterfaceStyle == .dark
                    ? UIColor(red: 0x2C / 255, green: 0xC2 / 255, blue: 0xBC / 255, alpha: 1)
                    : UIColor(red: 0x0A / 255, green: 0x8F / 255, blue: 0x8A / 255, alpha: 1)
            })
        }
    }

    static let unknownColor = Color(uiColor: .systemGray)
}

/// A hop's triangle, pointing the way it traveled: down for the way out, up
/// for the way back. It points at the world, so it never mirrors.
struct HopTriangle: Shape {
    let direction: PingRoute.Direction

    func path(in rect: CGRect) -> Path {
        var path = Path()
        if direction == .out {
            path.move(to: CGPoint(x: rect.minX, y: rect.minY))
            path.addLine(to: CGPoint(x: rect.maxX, y: rect.minY))
            path.addLine(to: CGPoint(x: rect.midX, y: rect.maxY))
        } else {
            path.move(to: CGPoint(x: rect.minX, y: rect.maxY))
            path.addLine(to: CGPoint(x: rect.maxX, y: rect.maxY))
            path.addLine(to: CGPoint(x: rect.midX, y: rect.minY))
        }
        path.closeSubpath()
        return path
    }
}
