import Foundation
import UMSHMobileCore

struct RadioSnapshot: Equatable, Sendable {
    var linkState: RadioLinkState
    var name: String?
    var localIdentifier: UUID?
    var batteryPercentage: Int?
    /// Terminal voltage in millivolts, on radios that measure it. Stored as
    /// the device reports it; presentation converts to volts.
    var batteryVoltageMillivolts: Int?
    var chargeState: RadioChargeState?
    var batteryReadAt: Date?
    /// The battery reading came over an earlier connection to this radio:
    /// drawn dimmed, with its age, never as live. Its charge state is not
    /// carried.
    var batteryCached = false
    var deviceIdentity: MeshPublicIdentity?
    var hostState: RadioHostState
    var provisioning: RadioProvisioningSummary?
    /// `PROP_ALERT`, or `nil` on a radio that cannot make itself
    /// conspicuous (no `CAP_ALERT`)—the Find control is hidden then
    /// rather than shown disabled. Defaulted so the many
    /// no-radio-attached snapshots stay unchanged.
    var alert: RadioAlertState? = nil
    /// The device's wall clock as of when it last reported one, or `nil`
    /// on a radio without `CAP_TIME` and until the first reading arrives.
    var clock: RadioClock? = nil
    /// What the receiver reports, on a radio with `CAP_GNSS`. Carried on
    /// every update rather than taken once—a position is state to
    /// mirror, not an event.
    var position: RadioPosition? = nil
    var problemDescription: String?

    static let idle = Self(
        linkState: .idle,
        name: nil,
        localIdentifier: nil,
        batteryPercentage: nil,
        batteryVoltageMillivolts: nil,
        chargeState: nil,
        batteryReadAt: nil,
        deviceIdentity: nil,
        hostState: .unknown,
        provisioning: nil,
        problemDescription: nil
    )

    static let disconnected = Self(
        linkState: .idle,
        name: nil,
        localIdentifier: nil,
        batteryPercentage: nil,
        batteryVoltageMillivolts: nil,
        chargeState: nil,
        batteryReadAt: nil,
        deviceIdentity: nil,
        hostState: .unknown,
        provisioning: nil,
        problemDescription: "Radio disconnected"
    )

    static let previewReady = Self(
        linkState: .ready,
        name: "T-Echo",
        localIdentifier: UUID(uuidString: "F2A1073A-2FF5-4D85-B71D-6A81031A9C25"),
        batteryPercentage: 82,
        batteryVoltageMillivolts: 3_820,
        chargeState: .discharging,
        batteryReadAt: .now,
        deviceIdentity: MeshPublicIdentity(
            canonicalAddress: "111thX6LZfHDZZKUs92febYZhYRcXddmzfzF2NvTkPNE",
            hint: MeshNodeHint(bytes: Data([0x00, 0x01, 0x02]), text: "111t")
        ),
        hostState: .matchesCurrentIdentity,
        provisioning: RadioProvisioningSummary(
            capabilityCount: 8,
            hasHostFiltering: true,
            supportsOfflineQueue: true,
            supportsDelegatedAcknowledgments: false,
            supportsDeviceName: true,
            supportsLoRa: true,
            supportsDutyCycleLimit: true,
            supportsBattery: true,
            phyEnabled: true,
            frequencyKHz: 915_000,
            transmitPowerDBm: 14,
            bandwidthHz: 125_000,
            spreadingFactor: 9,
            codingRateDenominator: 5,
            dutyCycleNow: 65,
            dutyCycleLimit: 655,
            saved: .current,
            queuedFrames: 0,
            droppedFrames: 0,
            filterCount: 2,
            hostGroupCount: 1,
            hostPeerCount: 3,
            autoAcknowledgmentEnabled: false,
            supportsDeviceIdentity: true,
            devPeerAddresses: [],
            supportsTime: true,
            supportsGnss: true,
            supportsAdvert: true,
            supportsReboot: true,
            timeZoneRule: "PST8PDT,M3.2.0,M11.1.0",
            time24h: false,
            gnss: UlcpGnssSettingsRecord(
                enabled: true,
                identUpdate: true,
                identPrecision: 5,
                timeTrust: true
            ),
            advert: UlcpAdvertSettingsRecord(
                advertIntervalSeconds: 4 * 3600,
                beaconIntervalSeconds: 3600,
                startupBeacon: true
            )
        ),
        alert: RadioAlertState.none,
        clock: RadioClock(date: .now, readAt: .now),
        position: RadioPosition(
            UlcpGnssRecord(
                fix: .threeD,
                location: Data([0xB2, 0x59, 0x15, 0x00, 0x00]),
                latitudeDeg: 37.7749,
                longitudeDeg: -122.4194,
                locationCellMeters: 38.2,
                altitudeM: 71,
                accuracyDm: 62,
                satellitesUsed: 9,
                satellitesInView: 14
            )
        ),
        problemDescription: nil
    )

    /// Whether the radio is running on external power, which follows from
    /// the charge state rather than being reported separately.
    var isExternallyPowered: Bool? {
        chargeState.map { $0 != .discharging }
    }

    /// Whether the radio measures its own power state at all
    /// (`CAP_BATTERY`). False on a radio that will never report one, so
    /// power detail is hidden rather than shown as unavailable.
    var reportsBattery: Bool {
        provisioning?.supportsBattery ?? false
    }

    /// Takes the moment to describe the reading's age from, so a view
    /// shows it under a timeline rather than once.
    func accessibleSummary(now: Date) -> String {
        var parts = [linkState.accessibilityLabel]
        if let name {
            parts.append(name)
        }
        parts += batteryAccessibilityClauses(now: now)
        // Whole localized clauses, joined the locale's way (as Android's
        // ListFormatter does), never a hard-coded separator.
        return parts.formatted(.list(type: .and, width: .narrow))
    }

    /// The battery alone, as VoiceOver reads it, or `nil` when there is
    /// nothing to say about it.
    func batteryAccessibilityText(now: Date) -> String? {
        let parts = batteryAccessibilityClauses(now: now)
        return parts.isEmpty ? nil : parts.formatted(.list(type: .and, width: .narrow))
    }

    private func batteryAccessibilityClauses(now: Date) -> [String] {
        var parts: [String] = []
        // A radio charging off a rail it cannot estimate a level from
        // still reports its terminal voltage, which is a measurement
        // rather than the absence of one.
        let age = batteryCached ? batteryReadAt.map { AgePresentation.text(since: $0, now: now) } : nil
        if let batteryPercentage {
            if let age {
                parts.append(String(localized: "Battery was \(batteryPercentage) percent \(age)", comment: "A battery reading from an earlier connection to the radio, with its age, such as “12 min. ago”. Has plural variants."))
            } else {
                parts.append(String(localized: "Battery \(batteryPercentage) percent", comment: "The radio's battery level. Has plural variants."))
            }
        } else if let millivolts = batteryVoltageMillivolts {
            let volts = formattedVolts(millivolts)
            if let age {
                parts.append(String(localized: "Battery was \(volts) \(age)", comment: "A battery voltage, such as “3.82 V”, from an earlier connection to the radio, with its age, such as “12 min. ago”."))
            } else {
                parts.append(String(localized: "Battery \(volts)", comment: "The radio's battery voltage, such as “3.82 V”."))
            }
        } else if reportsBattery {
            parts.append(String(localized: "Battery level unavailable", comment: "The radio measures its battery but has not reported a reading."))
        }
        if let chargeState {
            parts.append(chargeState.accessibilityLabel)
        }
        return parts
    }
}

/// Millivolts as the volts a person reads off a meter—3820 → "3.82 V".
/// Devices report terminal voltage in millivolts; nothing displays it that way.
func formattedVolts(_ millivolts: Int) -> String {
    let volts = Double(millivolts) / 1_000
    return volts.formatted(.number.precision(.fractionLength(2))) + " V"
}

/// What a radio's charging system is doing (`PROP_BATTERY`).
enum RadioChargeState: String, Equatable, Sendable {
    case discharging
    case charging
    case charged
    case notCharging

    init(_ state: UlcpChargeState) {
        self = switch state {
        case .discharging: .discharging
        case .charging: .charging
        case .charged: .charged
        case .notCharging: .notCharging
        }
    }

    var label: String {
        switch self {
        case .discharging: "Discharging"
        case .charging: "Charging"
        case .charged: "Charged"
        case .notCharging: "Not charging"
        }
    }

    var accessibilityLabel: String {
        switch self {
        case .discharging: String(localized: "Discharging", comment: "VoiceOver: the radio is running off its battery.")
        case .charging: String(localized: "Charging", comment: "VoiceOver: the radio's battery is charging.")
        case .charged: String(localized: "Charged, on external power", comment: "VoiceOver: the radio's battery is full and it runs on external power.")
        case .notCharging: String(localized: "Not charging, external power detected", comment: "VoiceOver: the radio has external power but is not charging its battery.")
        }
    }

    /// SF Symbol for the toolbar's external-power cue, or `nil` while the
    /// radio is running off its battery.
    var externalPowerSymbol: String? {
        switch self {
        case .discharging: nil
        case .charging: "bolt.fill"
        case .charged: "powerplug.fill"
        case .notCharging: "powerplug.fill"
        }
    }
}

enum RadioLinkState: String, Equatable, Sendable {
    case idle
    case unavailable
    case scanning
    case discovered
    case connecting
    case reconnecting
    /// A saved radio is out of reach, but a standing system connection
    /// request remains armed: the moment the radio powers on and
    /// advertises, iOS completes the connection—waking or relaunching
    /// the app in the background if needed.
    case waitingForRadio
    case pairing
    case attaching
    case synchronizing
    case awaitingHost
    case provisioning
    case configuring
    case attached
    case ready
    case disconnecting
    case failed

    var accessibilityLabel: String {
        switch self {
        case .idle: String(localized: "No radio connected", comment: "VoiceOver, radio status: no companion radio is connected.")
        case .unavailable: String(localized: "Bluetooth unavailable", comment: "Radio status: Bluetooth is off or not allowed.")
        case .scanning: String(localized: "Looking for companion radios", comment: "VoiceOver, radio status: searching for companion radios nearby.")
        case .discovered: String(localized: "Radio discovered", comment: "VoiceOver, radio status: a companion radio was found but is not connected.")
        case .connecting: String(localized: "Radio connecting", comment: "VoiceOver, radio status: the Bluetooth link to the radio is being set up.")
        case .reconnecting: String(localized: "Reconnecting to saved radio", comment: "VoiceOver, radio status: connecting again to the saved radio.")
        case .waitingForRadio: String(localized: "Waiting for the radio to appear", comment: "VoiceOver, radio status: the saved radio is off or out of reach; it connects when it appears.")
        case .pairing: String(localized: "Radio pairing", comment: "VoiceOver, radio status: the radio is pairing over Bluetooth.")
        case .attaching: String(localized: "Radio attaching", comment: "VoiceOver, radio status: the radio link is up and being attached.")
        case .synchronizing: String(localized: "Radio synchronizing", comment: "VoiceOver, radio status: reading the radio's state.")
        case .awaitingHost: String(localized: "Radio needs a host decision", comment: "VoiceOver, radio status: the radio has to be set up for this phone.")
        case .provisioning: String(localized: "Radio provisioning", comment: "VoiceOver, radio status: the radio is being set up for this phone.")
        case .configuring: String(localized: "Saving radio settings", comment: "VoiceOver, radio status: new settings are being applied to the radio.")
        case .attached: String(localized: "Radio attached", comment: "VoiceOver, radio status: the radio is attached.")
        case .ready: String(localized: "Radio connected", comment: "VoiceOver, radio status: the radio is connected and carrying mesh traffic.")
        case .disconnecting: String(localized: "Radio disconnecting", comment: "VoiceOver, radio status: the link to the radio is being taken down.")
        case .failed: String(localized: "Radio connection failed", comment: "VoiceOver, radio status: the last connection attempt failed.")
        }
    }

    var symbolName: String {
        switch self {
        case .attached, .ready: "antenna.radiowaves.left.and.right"
        case .scanning, .connecting, .reconnecting, .waitingForRadio, .pairing, .attaching,
             .synchronizing, .provisioning, .configuring:
            "antenna.radiowaves.left.and.right.circle"
        case .failed: "exclamationmark.triangle.fill"
        default: "antenna.radiowaves.left.and.right.slash"
        }
    }
}

/// A device's wall clock (`PROP_TIME`), paired with the instant it was
/// read.
///
/// The pairing is the point: a device reports an epoch, and an epoch alone
/// cannot be told apart from one read an hour ago. `readAt` is what lets a
/// screen say how far off the device is *now*.
struct RadioClock: Equatable, Sendable {
    /// What the device said the time was, or `nil` when it does not know
    ///—a device that has had no fix, no manual set, and no retained
    /// clock says so rather than reporting an epoch of zero.
    let date: Date?
    let readAt: Date

    /// How far the device's clock is from this phone's, accounting for
    /// the time since it was read. `nil` when the device has no clock.
    func drift(asOf now: Date = .now) -> TimeInterval? {
        date.map { $0.addingTimeInterval(now.timeIntervalSince(readAt)).timeIntervalSince(now) }
    }

    /// The drift stated the way a person would, or `nil` when the clocks
    /// agree closely enough that saying anything would be noise.
    func driftSummary(asOf now: Date = .now) -> String? {
        guard let drift = drift(asOf: now), abs(drift) >= 2 else { return nil }
        let magnitude = Duration.seconds(abs(drift.rounded()))
            .formatted(.units(allowed: [.days, .hours, .minutes, .seconds], maximumUnitCount: 2))
        return drift > 0
            ? String(localized: "\(magnitude) ahead of this iPhone", comment: "How far a device's clock runs ahead of this iPhone's, such as “3 min, 20 sec ahead of this iPhone”.")
            : String(localized: "\(magnitude) behind this iPhone", comment: "How far a device's clock runs behind this iPhone's, such as “3 min, 20 sec behind this iPhone”.")
    }
}

/// What a device's GNSS receiver reports (`PROP_GNSS_*`).
struct RadioPosition: Equatable, Sendable {
    let fix: UlcpFixKind
    /// Center of the reported cell. A location names a cell rather than a
    /// point, and `cellMeters` is how large that cell is—a pin drawn
    /// without it claims a precision the device did not report.
    let latitude: Double?
    let longitude: Double?
    let cellMeters: Double?
    let altitudeMeters: Int32?
    let accuracyDecimeters: UInt16?
    let satellitesUsed: UInt8
    let satellitesInView: UInt8?

    init(_ record: UlcpGnssRecord) {
        fix = record.fix
        latitude = record.latitudeDeg
        longitude = record.longitudeDeg
        cellMeters = record.locationCellMeters
        altitudeMeters = record.altitudeM
        accuracyDecimeters = record.accuracyDm
        satellitesUsed = record.satellitesUsed
        satellitesInView = record.satellitesInView
    }

    /// What the receiver is doing. "Searching" and "off" look identical
    /// on the wire, so the caller supplies whether the receiver is
    /// powered; without that, an off receiver would read as one failing
    /// to find the sky.
    func fixLabel(receiverEnabled: Bool?) -> String {
        switch fix {
        case .none:
            switch receiverEnabled {
            case false: "Receiver off"
            case true: "Searching"
            case nil: "No fix"
            }
        case .twoD: "2D fix"
        case .threeD: "3D fix"
        case .unknown: "Fix"
        }
    }

    /// Decimal places worth showing, matched to the cell the device
    /// reported: digits finer than the grid code resolves would be
    /// invented.
    var coordinateDecimals: Int {
        cellMeters.map { cell in
            let degreeMeters = 111_320.0
            return max(0, min(7, Int(log10(degreeMeters / max(cell, 0.01)).rounded(.up))))
        } ?? 5
    }

    var coordinateText: String? {
        guard let latitude, let longitude else { return nil }
        let format = FloatingPointFormatStyle<Double>.number
            .precision(.fractionLength(coordinateDecimals))
        return "\(latitude.formatted(format)), \(longitude.formatted(format))"
    }

    /// How large an area the reported cell covers, stated plainly.
    var cellText: String? {
        cellMeters.map { meters in
            meters >= 1_000
                ? "\((meters / 1_000).formatted(.number.precision(.fractionLength(0)))) km cell"
                : "\(meters.formatted(.number.precision(.fractionLength(meters < 10 ? 1 : 0)))) m cell"
        }
    }

    /// The receiver's own accuracy estimate. Scaled from dilution of
    /// precision rather than measured, and labeled as such wherever it
    /// is shown.
    var accuracyText: String? {
        accuracyDecimeters.map { decimeters in
            "±\((Double(decimeters) / 10).formatted(.number.precision(.fractionLength(1)))) m"
        }
    }

    var satellitesText: String {
        satellitesInView.map { "\(satellitesUsed) used of \($0) in view" }
            ?? "\(satellitesUsed) used"
    }
}

/// What the radio is doing to make itself findable (`PROP_ALERT`).
enum RadioAlertState: String, Equatable, Sendable {
    case none
    case locating

    init(_ state: UlcpAlertState) {
        self = switch state {
        case .none: .none
        case .locate: .locating
        }
    }

    var wire: UlcpAlertState {
        switch self {
        case .none: .none
        case .locating: .locate
        }
    }

    var isLocating: Bool { self == .locating }
}

enum RadioHostState: String, Equatable, Sendable {
    case unknown
    case localIdentityUnavailable
    case unsupported
    case unclaimed
    case matchesCurrentIdentity
    case belongsToAnotherIdentity
    case claiming

    static func classify(radioKey: Data, selectedHostKey: Data?) -> Self {
        guard let selectedHostKey else { return .localIdentityUnavailable }
        if radioKey.isEmpty { return .unclaimed }
        if radioKey == selectedHostKey { return .matchesCurrentIdentity }
        return .belongsToAnotherIdentity
    }
}

struct RadioProvisioningSummary: Equatable, Sendable {
    let capabilityCount: Int
    let hasHostFiltering: Bool
    let supportsOfflineQueue: Bool
    let supportsDelegatedAcknowledgments: Bool
    let supportsDeviceName: Bool
    let supportsLoRa: Bool
    let supportsDutyCycleLimit: Bool
    /// `CAP_BATTERY`: the radio measures and reports its own power state.
    let supportsBattery: Bool
    let phyEnabled: Bool
    let frequencyKHz: UInt32
    let transmitPowerDBm: Int8
    let bandwidthHz: UInt32?
    let spreadingFactor: UInt8?
    let codingRateDenominator: UInt8?
    let dutyCycleNow: UInt16?
    let dutyCycleLimit: UInt16?
    let saved: SavedSnapshotRecord?
    var queuedFrames: Int?
    let droppedFrames: UInt32?
    let filterCount: Int?
    var hostGroupCount: Int?
    var hostPeerCount: Int?
    var autoAcknowledgmentEnabled: Bool?
    /// Whether the radio has a device identity domain of its own
    /// (`CAP_DEV_IDENTITY`), including a peer list.
    var supportsDeviceIdentity: Bool = false
    /// Canonical addresses of the peers stored on the radio's device
    /// identity, read back losslessly. Present exactly when
    /// `supportsDeviceIdentity`; the device is the authority.
    var devPeerAddresses: [String]? = nil
    /// Whether the radio keeps key tables on the phone identity's behalf
    /// (`CAP_HOST_KEYS`), which is what host group reconciliation needs.
    var supportsHostKeys: Bool = false
    /// `CAP_TIME`: the radio keeps a wall clock. Says nothing about
    /// whether it currently knows what time it is.
    var supportsTime: Bool = false
    /// `CAP_GNSS`: a receiver is fitted, so the radio can locate itself.
    var supportsGnss: Bool = false
    /// `CAP_ADVERT`: the radio announces itself on a schedule of its own.
    var supportsAdvert: Bool = false
    /// `CAP_REBOOT`: the radio can restart, and so can be restarted, put
    /// into DFU, or factory reset.
    var supportsReboot: Bool = false
    /// `PROP_TZ_RULE`, a POSIX TZ rule. Present exactly when
    /// `supportsTime` and the radio reported it.
    var timeZoneRule: String? = nil
    /// `PROP_TIME_24H`. Present exactly when `supportsTime` and the radio
    /// reported it.
    var time24h: Bool? = nil
    /// The positioning policy. Present exactly when `supportsGnss` and
    /// the radio reported the whole of it.
    var gnss: UlcpGnssSettingsRecord? = nil
    /// The advertisement policy. Present exactly when `supportsAdvert`
    /// and the radio reported the whole of it.
    var advert: UlcpAdvertSettingsRecord? = nil
    /// `PROP_PROTOCOL_VERSION`, as the session checked it.
    var protocolVersion: UlcpProtocolVersionRecord? = nil
    /// Every capability code the radio listed, in its order.
    var capabilities: [UInt32] = []
    /// `PROP_DEV_VERSION`: the firmware, as the radio names it. Absent when
    /// it would not say and in a lazy session.
    var deviceVersion: String? = nil
    /// `PROP_DEV_MODEL`: the hardware, when the radio names it.
    var deviceModel: String? = nil
}

/// The intervals the settings UI offers, in seconds, with 0 meaning off,
/// for this phone and for its devices alike.
///
/// A short list of round periods rather than a free number field: the
/// choice is how much of the mesh's airtime a node claims, and an operator
/// picks that from sensible options rather than typing seconds. The core
/// supplies the lists, each inside the range a device accepts. Read from
/// the bindings directly, not through `CoreLimits`, so this file still
/// compiles alone against them.
let advertisementIntervalChoices: [UInt32] = mobileLimits().advertIntervalChoicesS
let beaconIntervalChoices: [UInt32] = mobileLimits().beaconIntervalChoicesS

/// An interval as "Every 4 hours", or "Off" for zero.
func formattedAnnouncementInterval(_ seconds: UInt32, locale: Locale = .current) -> String {
    guard seconds > 0 else {
        return String(localized: "Off", locale: locale, comment: "An announcement interval of zero.")
    }
    let spelled = Duration.seconds(seconds)
        .formatted(.units(allowed: [.hours, .minutes], width: .wide).locale(locale))
    return String(localized: "Every \(spelled)", locale: locale, comment: "An announcement interval. The placeholder is a duration, such as 4 hours or 20 minutes.")
}

/// How long a device has been up, at the same two-unit scale the clock
/// drift uses: "12 days, 6 hours".
func formattedUptime(_ seconds: UInt32) -> String {
    Duration.seconds(seconds)
        .formatted(.units(allowed: [.days, .hours, .minutes, .seconds], maximumUnitCount: 2))
}

/// A duty limit or usage figure as a percentage, carrying enough digits to
/// tell the small limits apart.
func formattedDutyCycle(_ value: UInt16) -> String {
    let percent = Double(value) * 100 / Double(UInt16.max)
    return (percent / 100).formatted(.percent.precision(.fractionLength(percent < 1 ? 2 : 1)))
}

/// An offset in minutes east of UTC as "UTC−07:00".
func formattedUTCOffset(_ minutes: Int16) -> String {
    let sign = minutes < 0 ? "−" : "+"
    let magnitude = abs(Int(minutes))
    return String(format: "UTC%@%02d:%02d", sign, magnitude / 60, magnitude % 60)
}

/// This iPhone's current offset from UTC, in minutes east—the offset in
/// effect right now, daylight saving included.
var phoneUTCOffsetMinutes: Int16 {
    Int16(TimeZone.current.secondsFromGMT() / 60)
}

/// This iPhone's time zone as a device takes it: the zone's own rule,
/// daylight saving and all, or failing that the offset in effect now.
var phoneTimeZoneRule: String {
    phoneZoneRule(identifier: TimeZone.current.identifier, minutesEast: phoneUTCOffsetMinutes)
}

/// A zone rule as what it reads at `date`: "PDT (UTC−07:00)", or just the
/// offset for a zone named by its offset.
func formattedTimeZoneRule(_ rule: String, at date: Date = .now) -> String {
    let instant = Int64(date.timeIntervalSince1970)
    guard let minutes = ruleOffsetMin(rule: rule, unixSeconds: instant) else { return rule }
    let offset = formattedUTCOffset(minutes)
    guard let name = ruleAbbreviation(rule: rule, unixSeconds: instant),
          name != "UTC", name.allSatisfy(\.isLetter)
    else { return offset }
    return "\(name) (\(offset))"
}

/// A time zone a device can be given, as the picker lists it: what this
/// iPhone calls it, the rule it keeps, and the cities that keep it.
struct DeviceTimeZone: Identifiable, Hashable, Sendable {
    let name: String
    let rule: String
    /// The offset the rule keeps when the list was made, in minutes east.
    let offsetMinutes: Int16
    let cities: [String]

    var id: String { "\(name)\n\(rule)" }

    func matches(_ query: String) -> Bool {
        name.localizedStandardContains(query)
            || cities.contains { $0.localizedStandardContains(query) }
    }

    /// Every zone in this iPhone's database that a device accepts, west to
    /// east by the offset each keeps at `date`.
    ///
    /// Cities that keep the same rule under the same name share a row: the
    /// device holds the rule alone, so it could not tell them apart. Reads
    /// the zone database, so it belongs off the main thread.
    static func all(at date: Date = .now) -> [DeviceTimeZone] {
        struct Key: Hashable {
            let name: String
            let rule: String
        }
        let instant = Int64(date.timeIntervalSince1970)
        var cities: [Key: Set<String>] = [:]
        for identifier in Set(TimeZone.knownTimeZoneIdentifiers + ["UTC"]) {
            guard let zone = TimeZone(identifier: identifier),
                  let rule = zoneRule(identifier: identifier)
            else { continue }
            // A zone that never changes is named for the time it keeps:
            // Arizona is on Mountain Standard Time, not Mountain Time.
            let style: NSTimeZone.NameStyle =
                zone.nextDaylightSavingTimeTransition(after: date) == nil ? .standard : .generic
            guard let name = zone.localizedName(for: style, locale: .current) else { continue }
            // "America/Argentina/Buenos_Aires" is Buenos Aires; "UTC" is
            // no city at all.
            let parts = identifier.split(separator: "/")
            let city = parts.count > 1 ? parts.last.map { $0.replacingOccurrences(of: "_", with: " ") } : nil
            cities[Key(name: name, rule: rule), default: []].formUnion(city.map { [$0] } ?? [])
        }
        return cities.compactMap { key, cities in
            ruleOffsetMin(rule: key.rule, unixSeconds: instant).map {
                DeviceTimeZone(
                    name: key.name,
                    rule: key.rule,
                    offsetMinutes: $0,
                    cities: cities.sorted { $0.localizedStandardCompare($1) == .orderedAscending }
                )
            }
        }
        .sorted {
            $0.offsetMinutes != $1.offsetMinutes
                ? $0.offsetMinutes < $1.offsetMinutes
                : $0.name.localizedStandardCompare($1.name) == .orderedAscending
        }
    }
}

extension UlcpFixKind {
    var symbolName: String {
        switch self {
        case .none: "location.slash"
        case .twoD, .threeD, .unknown: "location.fill"
        }
    }
}

/// How many nodes a device will let manage it over the mesh, for labels
/// only—the device's own `NOMEM` stays authoritative.
let deviceAdminCapacity = Int(ulcpMaxDevAdmins())

extension SavedSnapshotRecord {
    /// One-line answer to "is this radio armed for restart?".
    var summary: String {
        switch self {
        case .none: String(localized: "No", comment: "Whether the radio has saved settings")
        case .current: String(localized: "Yes", comment: "Whether the radio has saved settings")
        case .fallback: String(localized: "Yes, out of date", comment: "Saved settings: an older save is in effect")
        case .unreadable: String(localized: "No—save failed to load", comment: "Saved settings: none could be read")
        case .partial: String(localized: "Yes, in part", comment: "Saved settings: some could not be used")
        }
    }

    /// What the operator has to do about it, when there is something.
    /// A radio in any of these states works normally and looks normal;
    /// this text is the only place it surfaces.
    var warning: String? {
        switch self {
        case .none, .current: nil
        case .fallback:
            String(localized: "The radio recovered older settings after its last save could not be read. Save again to store the current configuration.")
        case .unreadable:
            String(localized: "The radio's saved settings could not be read and it started with factory defaults. Save again to restore autonomous operation.")
        case .partial:
            String(localized: "The radio could not use some of its saved settings and started those with defaults. Check its settings, then save again.")
        }
    }
}

extension RadioSnapshot {
    /// The radio can carry this phone's traffic: attached, and set up for
    /// this phone's identity.
    var carriesThisPhone: Bool {
        (linkState == .attached || linkState == .ready) && hostState == .matchesCurrentIdentity
    }
}

/// How a radio's state reads in a few words, and the color of the dot
/// beside them: the same states the Settings row and the Companion Radio
/// page show.
enum RadioStatusTone: Equatable, Sendable {
    case connected
    case working
    case problem
    case off
}

extension RadioLinkState {
    var statusLabel: String {
        switch self {
        case .attached, .ready:
            String(localized: "Connected", comment: "Radio status: attached and carrying mesh traffic.")
        case .waitingForRadio:
            String(localized: "Waiting for radio", comment: "Radio status: the saved radio is off or out of reach; it connects when it appears.")
        case .scanning:
            String(localized: "Looking for radios", comment: "Radio status: searching for companion radios nearby.")
        case .connecting, .reconnecting, .pairing:
            String(localized: "Connecting", comment: "Radio status: the Bluetooth link to the radio is being set up.")
        case .attaching, .synchronizing, .awaitingHost, .provisioning:
            String(localized: "Syncing", comment: "Radio status: connected, reading the radio's state before traffic starts.")
        case .configuring:
            String(localized: "Saving settings", comment: "Radio status: new settings are being applied to the radio.")
        case .disconnecting:
            String(localized: "Disconnecting", comment: "Radio status: the link to the radio is being taken down.")
        case .failed:
            String(localized: "Couldn't connect", comment: "Radio status: the last connection attempt failed.")
        case .unavailable:
            String(localized: "Bluetooth unavailable", comment: "Radio status: Bluetooth is off or not allowed.")
        case .idle, .discovered:
            String(localized: "Not connected", comment: "Radio status: no link to a radio.")
        }
    }

    var statusTone: RadioStatusTone {
        switch self {
        case .attached, .ready: .connected
        case .waitingForRadio, .scanning, .connecting, .reconnecting, .pairing, .attaching,
             .synchronizing, .awaitingHost, .provisioning, .configuring, .disconnecting:
            .working
        case .failed, .unavailable: .problem
        case .idle, .discovered: .off
        }
    }
}

extension RadioSnapshot {
    /// The link state as the Settings row and the Companion Radio page
    /// show it: a radio that refused to be set up for this phone sits
    /// waiting for a host with the reason on the snapshot, and the core
    /// tries once per connection, so it reads as a failure.
    var shownLinkState: RadioLinkState {
        linkState == .awaitingHost && problemDescription != nil ? .failed : linkState
    }

    /// The state, with the battery level when this link reported one
    /// ("Connected · 78%"). A reading from an earlier connection is left
    /// out: a row has no room for its age, and without it the level reads
    /// as live.
    var statusLine: String {
        let state = shownLinkState.statusLabel
        guard !batteryCached, let batteryPercentage else { return state }
        let level = (Double(batteryPercentage) / 100).formatted(.percent)
        return String(
            localized: "\(state) · \(level)",
            comment: "A radio's status, then its battery level, such as “Connected · 78%”."
        )
    }
}

/// How far along a link on its way up is, as the Companion Radio page draws
/// it: three steps, each covering several link states.
enum RadioConnectionStep: Int, CaseIterable, Comparable, Sendable {
    /// Finding the radio and bringing the Bluetooth link up.
    case connect
    /// Reading the radio's state and setting it up for this phone.
    case sync
    /// Carrying mesh traffic.
    case ready

    static func < (lhs: Self, rhs: Self) -> Bool { lhs.rawValue < rhs.rawValue }
}

extension RadioLinkState {
    /// The step this state belongs to, or `nil` for a link that is not on
    /// its way up: waiting, failed, idle, or being taken down. Saving
    /// settings happens on a link already up, so it is not a step either.
    var connectionStep: RadioConnectionStep? {
        switch self {
        case .scanning, .connecting, .pairing, .reconnecting: .connect
        case .attaching, .synchronizing, .awaitingHost, .provisioning: .sync
        case .attached, .ready: .ready
        case .idle, .unavailable, .discovered, .waitingForRadio, .configuring,
             .disconnecting, .failed:
            nil
        }
    }
}
