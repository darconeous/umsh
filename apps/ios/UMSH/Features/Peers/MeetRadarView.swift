import SwiftUI
import UMSHMobileCore

/// What a device on the radar is doing in the exchange.
enum MeetRadarRole: Equatable {
    /// Listed, nothing under way with it.
    case listed
    /// It asked this phone and waits for a tap. Any number can at once.
    case asking
    /// This phone asked it, or is in an attempt with it.
    case awaited
}

/// A device the radar draws, and its part in the exchange.
struct MeetRadarEntry: Identifiable, Equatable {
    let device: MobileMeetDeviceRecord
    let role: MeetRadarRole
    var id: UInt32 { device.id }
    var name: String { MeetModels.bundled.name(model: device.model) }
    /// Its model's name, or `nil` for a model this app does not know.
    var knownName: String? { MeetModels.bundled.knownName(model: device.model) }
}

/// What the radar shows for a Meet state.
enum MeetRadarContent {
    /// The devices to draw: every listed one, each that asked this phone
    /// marked as asking, plus the device this phone asked or is in an
    /// attempt with. That one stops sending Hellos once an attempt begins,
    /// so its row can age out of `devices` before the attempt does.
    static func entries(for state: MobileMeetStateRecord?) -> [MeetRadarEntry] {
        guard let state else { return [] }
        var entries = state.devices.map { MeetRadarEntry(device: $0, role: $0.asks ? .asking : .listed) }
        let awaited: MobileMeetDeviceRecord? = switch state.exchange {
        case let .asking(device), let .accepted(device), let .comparing(device, _, _): device
        case .closed, .opening, .idle, .ended, .exchanged: nil
        }
        if let awaited {
            if let index = entries.firstIndex(where: { $0.id == awaited.id }) {
                entries[index] = MeetRadarEntry(device: entries[index].device, role: .awaited)
            } else {
                entries.append(MeetRadarEntry(device: awaited, role: .awaited))
            }
        }
        return entries
    }

    /// The line under the radar. Devices asking this phone come first,
    /// since only a tap answers them. `reduceMotion` names how they are
    /// drawn: glowing rather than bouncing. A screen's name in it is marked
    /// strong and drawn in the primary color, so it reads as a name, not a
    /// verb.
    static func caption(for entries: [MeetRadarEntry], reduceMotion: Bool = false) -> AttributedString {
        let asking = entries.filter { $0.role == .asking }
        if asking.count > 1 {
            if reduceMotion {
                return AttributedString(localized:
                    "Tap a glowing device to exchange.",
                    comment: "Add Peer, under the radar with Reduce Motion on: several nearby devices asked to exchange contacts, and each glows in its color."
                )
            }
            return AttributedString(localized:
                "Tap a bouncing device to exchange.",
                comment: "Add Peer, under the radar: several nearby devices asked to exchange contacts, and each bounces in place."
            )
        }
        if let asking = asking.first {
            if let name = asking.knownName {
                return AttributedString(localized:
                    "Tap \(name) to exchange.",
                    comment: "Add Peer, under the radar: a nearby device asked to exchange contacts; the placeholder is its model, such as T-Deck."
                )
            }
            return AttributedString(localized:
                "Tap the device to exchange.",
                comment: "Add Peer, under the radar: a nearby device of a model this app does not know asked to exchange contacts."
            )
        }
        if let awaited = entries.first(where: { $0.role == .awaited }) {
            if let name = awaited.knownName {
                return AttributedString(localized:
                    "Waiting for \(name).",
                    comment: "Add Peer, under the radar: this phone asked a nearby device to exchange contacts; the placeholder is its model, such as iPhone."
                )
            }
            return AttributedString(localized:
                "Waiting for the other device.",
                comment: "Add Peer, under the radar: this phone asked a nearby device of a model this app does not know to exchange contacts."
            )
        }
        if entries.isEmpty {
            return primaryStrong(AttributedString(localized:
                "To add a nearby device, open **Add Peer** on that device.",
                comment: "Add Peer, under the radar while no device is nearby. **Add Peer** is this screen's name, drawn emphasized; keep the asterisks around its translation."
            ))
        }
        return AttributedString(localized:
            "Tap the color on their screen.",
            comment: "Add Peer, under the radar: pick the device wearing the color the other person's screen shows beside You."
        )
    }

    /// Draws the strongly emphasized runs in the primary color.
    private static func primaryStrong(_ text: AttributedString) -> AttributedString {
        var text = text
        for run in text.runs where run.inlinePresentationIntent?.contains(.stronglyEmphasized) == true {
            text[run.range].foregroundColor = .primary
        }
        return text
    }

    /// Why an attempt, or an ask of this phone's, ended, shown briefly over
    /// the radar.
    ///
    /// A timeout names no one: the core also times out a step this phone's
    /// own holder never took.
    static func endingNotice(_ reason: MobileMeetEnd, device: MobileMeetDeviceRecord?) -> String {
        let name = device.flatMap { MeetModels.bundled.knownName(model: $0.model) }
        switch (reason, name) {
        case let (.notNow, name?):
            return String(localized: "\(name) declined.", comment: "Add Peer notice: the other device turned the exchange down; the placeholder is its model, such as iPhone.")
        case (.notNow, nil):
            return String(localized: "The other device declined.", comment: "Add Peer notice: the other device, of a model this app does not know, turned the exchange down.")
        case let (.busy, name?):
            return String(localized: "\(name) was busy.", comment: "Add Peer notice: the other device was in another exchange; the placeholder is its model, such as iPhone.")
        case (.busy, nil):
            return String(localized: "The other device was busy.", comment: "Add Peer notice: the other device, of a model this app does not know, was in another exchange.")
        case let (.left, name?):
            return String(localized: "\(name) left.", comment: "Add Peer notice: the other device backed out or closed Add Peer; the placeholder is its model, such as iPhone.")
        case (.left, nil):
            return String(localized: "The other device left.", comment: "Add Peer notice: the other device, of a model this app does not know, backed out or closed Add Peer.")
        case (.timedOut, _):
            return String(localized: "Timed out. Nothing saved.", comment: "Add Peer notice: a step of the exchange took too long, on either side.")
        case (.different, _):
            return String(localized: "Codes differ. Nothing saved.", comment: "Add Peer notice: a holder found the two codes different.")
        case (.failed, _):
            return String(localized: "Not exchanged. Nothing saved.", comment: "Add Peer notice: the exchange ended without contacts crossing.")
        }
    }
}

/// A session color as VoiceOver names it: a coarse hue, enough to tell
/// apart the colors on two screens, since the core renews a key whose hue
/// sits close to a same-model neighbor's.
enum MeetColorName {
    static func name(rgb: UInt32) -> String {
        let red = Double((rgb >> 16) & 0xFF) / 255
        let green = Double((rgb >> 8) & 0xFF) / 255
        let blue = Double(rgb & 0xFF) / 255
        let high = max(red, green, blue)
        let chroma = high - min(red, green, blue)
        if high == 0 || chroma / high < 0.2 {
            return String(localized: "gray", comment: "VoiceOver: a device's session color on Add Peer, read after its name, such as “iPhone, gray”.")
        }
        var hue: Double = if high == red {
            60 * ((green - blue) / chroma)
        } else if high == green {
            60 * ((blue - red) / chroma + 2)
        } else {
            60 * ((red - green) / chroma + 4)
        }
        if hue < 0 { hue += 360 }
        switch hue {
        case 15..<45:
            return String(localized: "orange", comment: "VoiceOver: a device's session color on Add Peer, read after its name, such as “iPhone, orange”.")
        case 45..<70:
            return String(localized: "yellow", comment: "VoiceOver: a device's session color on Add Peer, read after its name, such as “iPhone, yellow”.")
        case 70..<160:
            return String(localized: "green", comment: "VoiceOver: a device's session color on Add Peer, read after its name, such as “iPhone, green”.")
        case 160..<195:
            return String(localized: "teal", comment: "VoiceOver: a device's session color on Add Peer, read after its name, such as “iPhone, teal”.")
        case 195..<255:
            return String(localized: "blue", comment: "VoiceOver: a device's session color on Add Peer, read after its name, such as “iPhone, blue”.")
        case 255..<290:
            return String(localized: "purple", comment: "VoiceOver: a device's session color on Add Peer, read after its name, such as “iPhone, purple”.")
        case 290..<345:
            return String(localized: "pink", comment: "VoiceOver: a device's session color on Add Peer, read after its name, such as “iPhone, pink”.")
        default:
            return String(localized: "red", comment: "VoiceOver: a device's session color on Add Peer, read after its name, such as “iPhone, red”.")
        }
    }
}

extension MeetRadarEntry {
    /// The device as VoiceOver reads it: its model, then its color.
    var accessibilityLabel: Text {
        Text(
            "\(name), \(MeetColorName.name(rgb: device.colorRgb))",
            comment: "VoiceOver label of a nearby device on Add Peer: its model, then its session color, such as “iPhone, blue”."
        )
    }
}

/// Where devices sit on the radar: each at an angle drawn from its id, kept
/// for as long as it stays listed, and nearer the center the nearer it seems.
enum MeetRadarLayout {
    /// The fewest degrees between two devices.
    static let separation = 50.0

    /// The angle a device would take on an empty radar, in degrees.
    static func preferredAngle(for id: UInt32) -> Double {
        var x = id &* 0x9E37_79B1
        x ^= x >> 15
        x = x &* 0x85EB_CA77
        x ^= x >> 13
        return Double(x) / Double(UInt32.max) * 360
    }

    /// The angle nearest its preferred one that keeps `separation` clear of
    /// `taken`, or, on a radar too full for that, the one farthest from
    /// its neighbors.
    static func angle(for id: UInt32, avoiding taken: some Collection<Double>) -> Double {
        let preferred = preferredAngle(for: id)
        var best = (angle: preferred, clearance: -1.0)
        for step in 0..<36 {
            let offset = Double((step + 1) / 2) * 10 * (step.isMultiple(of: 2) ? 1 : -1)
            let candidate = normalized(preferred + offset)
            let clearance = taken.map { distance(candidate, $0) }.min() ?? 360
            if clearance >= separation {
                return candidate
            }
            if clearance > best.clearance {
                best = (candidate, clearance)
            }
        }
        return best.angle
    }

    /// How far out a device sits, as a fraction of the radar's radius.
    static func radiusFraction(nearness: UInt8?) -> Double {
        switch nearness {
        case 3?: 0.56
        case 2?: 0.65
        case 1?: 0.74
        case 0?: 0.83
        default: 0.70
        }
    }

    private static func normalized(_ degrees: Double) -> Double {
        let remainder = degrees.truncatingRemainder(dividingBy: 360)
        return remainder < 0 ? remainder + 360 : remainder
    }

    private static func distance(_ a: Double, _ b: Double) -> Double {
        let difference = abs(a - b).truncatingRemainder(dividingBy: 360)
        return min(difference, 360 - difference)
    }
}

/// Add Peer's radar: this phone in the middle wearing its session color,
/// and the devices that have Add Peer open around it. Tapping one asks,
/// accepts, or withdraws, as `MeetGesture` decides.
struct MeetRadar: View {
    /// This phone's session color; gray until its session is up.
    let ownColor: UInt32?
    let ownModel: UInt16
    /// The radio can carry the exchange; drawn dashed and empty otherwise.
    let active: Bool
    let entries: [MeetRadarEntry]
    var tap: (UInt32) -> Void = { _ in }
    /// The widest the rings may draw; the page shrinks it to fit.
    var maxDiameter: CGFloat = MeetRadar.largestDiameter

    /// The rings' size when nothing presses on them.
    static let largestDiameter: CGFloat = 320
    /// Below this, devices around the rings would crowd each other.
    static let smallestDiameter: CGFloat = 180

    @State private var angles: [UInt32: Double] = [:]

    private static let deviceDiameter: CGFloat = 54
    private static let ownDiameter: CGFloat = 64
    private static let idleGray: UInt32 = 0x8E8E93

    var body: some View {
        GeometryReader { geometry in
            let radius = min(geometry.size.width, geometry.size.height) / 2
            let center = CGPoint(x: geometry.size.width / 2, y: geometry.size.height / 2)
            ZStack {
                rings(radius: radius)
                    .position(center)
                you
                    .position(center)
                if active {
                    ForEach(entries) { entry in
                        device(entry)
                            .position(point(for: entry, center: center, radius: radius))
                            .transition(.scale.combined(with: .opacity))
                    }
                }
            }
        }
        .aspectRatio(1, contentMode: .fit)
        .frame(maxWidth: maxDiameter)
        .padding(.vertical, 30)
        .frame(maxWidth: .infinity)
        .animation(.smooth, value: entries)
        .onAppear(perform: place)
        .onChange(of: entries.map(\.id)) { place() }
        .accessibilityElement(children: .contain)
    }

    private func rings(radius: CGFloat) -> some View {
        ZStack {
            if active {
                Circle()
                    .fill(RadialGradient(
                        colors: [Color.accentColor.opacity(0.10), Color.accentColor.opacity(0.02)],
                        center: .center, startRadius: 0, endRadius: radius
                    ))
                ForEach([(0.39, 0.30), (0.69, 0.20), (1.0, 0.12)], id: \.0) { fraction, opacity in
                    Circle()
                        .stroke(Color.accentColor.opacity(opacity), lineWidth: 1.3)
                        .frame(width: radius * 2 * fraction, height: radius * 2 * fraction)
                }
            } else {
                ForEach([0.39, 0.69, 1.0], id: \.self) { fraction in
                    Circle()
                        .stroke(Color.secondary.opacity(0.45), style: StrokeStyle(lineWidth: 1.2, dash: [4, 6]))
                        .frame(width: radius * 2 * fraction, height: radius * 2 * fraction)
                }
            }
        }
        .frame(width: radius * 2, height: radius * 2)
        .accessibilityHidden(true)
    }

    private var you: some View {
        RingedGlyph(
            color: active ? ownColor ?? Self.idleGray : Self.idleGray,
            model: ownModel,
            diameter: Self.ownDiameter
        )
        .overlay(alignment: .top) {
            Text("You", comment: "Add Peer's radar: this phone, in the middle.")
                .font(.footnote.weight(.semibold))
                .foregroundStyle(.secondary)
                .fixedSize()
                .offset(y: Self.ownDiameter + 6)
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(youAccessibilityLabel)
    }

    private var youAccessibilityLabel: Text {
        guard active, let ownColor else {
            return Text("You", comment: "Add Peer's radar: this phone, in the middle.")
        }
        return Text(
            "You, \(MeetColorName.name(rgb: ownColor))",
            comment: "VoiceOver label of this phone in the middle of Add Peer's radar, then its session color, such as “You, orange”."
        )
    }

    private func device(_ entry: MeetRadarEntry) -> some View {
        Button {
            tap(entry.id)
        } label: {
            MeetRadarDevice(entry: entry, diameter: Self.deviceDiameter)
                .overlay(alignment: .top) {
                    Text(verbatim: entry.name)
                        .font(.footnote.weight(.semibold))
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                        .fixedSize()
                        .offset(y: Self.deviceDiameter + 6)
                }
                .contentShape(Circle().inset(by: -8))
        }
        .buttonStyle(.plain)
        .accessibilityLabel(entry.accessibilityLabel)
        .accessibilityValue(entry.role.accessibilityValue)
        .accessibilityIdentifier("meet.device")
    }

    private func point(for entry: MeetRadarEntry, center: CGPoint, radius: CGFloat) -> CGPoint {
        let degrees = angles[entry.id] ?? MeetRadarLayout.preferredAngle(for: entry.id)
        let radians = degrees * .pi / 180
        let distance = radius * MeetRadarLayout.radiusFraction(nearness: entry.device.nearness)
        return CGPoint(x: center.x + distance * cos(radians), y: center.y + distance * sin(radians))
    }

    /// Keeps the angles of devices still listed and gives new ones theirs.
    private func place() {
        let ids = Set(entries.map(\.id))
        var placed = angles.filter { ids.contains($0.key) }
        for entry in entries where placed[entry.id] == nil {
            placed[entry.id] = MeetRadarLayout.angle(for: entry.id, avoiding: placed.values)
        }
        if placed != angles {
            angles = placed
        }
    }
}

private extension MeetRadarRole {
    var accessibilityValue: Text {
        switch self {
        case .listed: Text(verbatim: "")
        case .asking: Text("Wants to exchange", comment: "VoiceOver value of a device on Add Peer's radar that asked to exchange contacts.")
        case .awaited: Text("Waiting", comment: "VoiceOver value of a device on Add Peer's radar that this phone asked to exchange contacts.")
        }
    }
}

/// A device's glyph inside a ring of the card's color, so it stands off the
/// radar's rings.
private struct RingedGlyph: View {
    let color: UInt32
    let model: UInt16
    let diameter: CGFloat

    var body: some View {
        MeetGlyph(color: color, model: model, diameter: diameter)
            .padding(3)
            .background(Circle().fill(Color(.secondarySystemGroupedBackground)))
            .padding(-3)
    }
}

extension EnvironmentValues {
    /// Draws the radar as Reduce Motion does, whatever the setting: the
    /// Component Gallery's way to show it, since the setting itself cannot
    /// be overridden.
    @Entry var meetRadarReducesMotion = false
}

/// One device on the radar, drawn for its part in the exchange.
private struct MeetRadarDevice: View {
    let entry: MeetRadarEntry
    let diameter: CGFloat

    @Environment(\.accessibilityReduceMotion) private var systemReducesMotion
    @Environment(\.meetRadarReducesMotion) private var radarReducesMotion
    private var reduceMotion: Bool { systemReducesMotion || radarReducesMotion }

    var body: some View {
        switch entry.role {
        case .listed:
            RingedGlyph(color: entry.device.colorRgb, model: entry.device.model, diameter: diameter)
        case .asking where reduceMotion:
            GlowingGlyph(entry: entry, diameter: diameter)
        case .asking:
            BouncingGlyph(entry: entry, diameter: diameter)
        case .awaited:
            AwaitedGlyph(entry: entry, diameter: diameter)
        }
    }
}

/// A device that asked: a burst of hops, a pause of about two seconds, and
/// again, for as long as it asks.
private struct BouncingGlyph: View {
    let entry: MeetRadarEntry
    let diameter: CGFloat

    @State private var burst = 0

    var body: some View {
        let color = Color(rgb: entry.device.colorRgb)
        ZStack {
            // Where it rests, while it is in the air.
            Circle()
                .fill(color.opacity(0.22))
                .overlay(Circle().stroke(color.opacity(0.9), style: StrokeStyle(lineWidth: 2, dash: [3, 4])))
                .frame(width: diameter, height: diameter)
            RingedGlyph(color: entry.device.colorRgb, model: entry.device.model, diameter: diameter)
                .keyframeAnimator(initialValue: 0.0, trigger: burst) { content, lift in
                    content.offset(y: -lift)
                } keyframes: { _ in
                    KeyframeTrack {
                        CubicKeyframe(22, duration: 0.17)
                        CubicKeyframe(0, duration: 0.17)
                        CubicKeyframe(18, duration: 0.16)
                        CubicKeyframe(0, duration: 0.16)
                        CubicKeyframe(12, duration: 0.14)
                        SpringKeyframe(0, duration: 0.2)
                    }
                }
        }
        .task {
            while !Task.isCancelled {
                burst += 1
                try? await Task.sleep(for: .seconds(3))
            }
        }
    }
}

/// A device that asked, with Reduce Motion on: a steady glow in its color.
private struct GlowingGlyph: View {
    let entry: MeetRadarEntry
    let diameter: CGFloat

    var body: some View {
        let color = Color(rgb: entry.device.colorRgb)
        RingedGlyph(color: entry.device.colorRgb, model: entry.device.model, diameter: diameter + 8)
            .background {
                Circle()
                    .fill(RadialGradient(
                        colors: [color.opacity(0.85), color.opacity(0)],
                        center: .center, startRadius: diameter * 0.4, endRadius: diameter
                    ))
                    .frame(width: diameter * 2, height: diameter * 2)
                Circle()
                    .stroke(color.opacity(0.5), lineWidth: 2)
                    .frame(width: diameter * 1.6, height: diameter * 1.6)
            }
    }
}

/// A device this phone asked: a ring in the tint turning around it, still
/// with Reduce Motion on.
private struct AwaitedGlyph: View {
    let entry: MeetRadarEntry
    let diameter: CGFloat

    @Environment(\.accessibilityReduceMotion) private var systemReducesMotion
    @Environment(\.meetRadarReducesMotion) private var radarReducesMotion
    private var reduceMotion: Bool { systemReducesMotion || radarReducesMotion }

    var body: some View {
        let ring = diameter + 16
        RingedGlyph(color: entry.device.colorRgb, model: entry.device.model, diameter: diameter)
            .background {
                Circle()
                    .stroke(Color.accentColor.opacity(0.22), lineWidth: 3.5)
                    .frame(width: ring, height: ring)
                TimelineView(.animation(paused: reduceMotion)) { context in
                    let turn = reduceMotion
                        ? 0
                        : context.date.timeIntervalSinceReferenceDate.truncatingRemainder(dividingBy: 1.2) / 1.2
                    Circle()
                        .trim(from: 0, to: 0.33)
                        .stroke(Color.accentColor, style: StrokeStyle(lineWidth: 3.5, lineCap: .round))
                        .rotationEffect(.degrees(turn * 360 - 90))
                        .frame(width: ring, height: ring)
                }
            }
    }
}

/// The radar's place in a crowd or at accessibility text sizes: a row per
/// device, those asking tinted in their colors.
struct MeetDeviceList: View {
    let entries: [MeetRadarEntry]
    var tap: (UInt32) -> Void = { _ in }

    var body: some View {
        ForEach(entries) { entry in
            Button {
                tap(entry.id)
            } label: {
                HStack(spacing: 12) {
                    MeetGlyph(color: entry.device.colorRgb, model: entry.device.model)
                    Text(verbatim: entry.name)
                        .font(.body.weight(.semibold))
                    Spacer()
                    switch entry.role {
                    case .awaited:
                        ProgressView()
                    case .asking, .listed:
                        if let nearness = entry.device.nearness {
                            MeetNearness(nearness: nearness)
                        }
                    }
                }
                .padding(.vertical, 2)
            }
            .foregroundStyle(.primary)
            .listRowBackground(
                entry.role == .asking
                    ? Color(rgb: entry.device.colorRgb).opacity(0.22)
                    : Color(.secondarySystemGroupedBackground)
            )
            .accessibilityLabel(entry.accessibilityLabel)
            .accessibilityValue(entry.role.accessibilityValue)
            .accessibilityIdentifier("meet.device")
        }
    }
}
