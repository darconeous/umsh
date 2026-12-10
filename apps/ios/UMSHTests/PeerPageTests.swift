import Foundation
import Testing
import UMSHMobileCore
@testable import UMSH

private let english = Locale(identifier: "en_US")
private let german = Locale(identifier: "de_DE")

private func node(
    capabilities: MeshNodeCapabilities? = nil,
    role: PeerRole = .chat,
    systemRole: MobileStoredSystemRole? = nil
) -> PeerSummary {
    PeerSummary(
        id: 1,
        identity: MeshPublicIdentity(
            canonicalAddress: "Rm7qHU2XmNkfXVGRHxTmN4PkLhoRQMVqktxmuQWY8Jfy",
            hint: MeshNodeHint(bytes: Data([1, 2, 3]), text: "Rm7")
        ),
        alias: nil,
        advertisedName: nil,
        systemRole: systemRole,
        storedRole: role,
        advertisedIdentity: capabilities.map {
            MeshNodeIdentity(
                roleCode: role.roleCode ?? 0,
                capabilityBits: $0,
                forwards: $0.contains(.repeater),
                name: nil,
                latitude: nil,
                longitude: nil,
                locationPrecision: nil,
                altitudeMeters: nil,
                timestamp: nil,
                signature: .valid
            )
        }
    )
}

private let everything = PeerVerb.Availability(identify: true, message: true, ping: true, neighbors: true, manage: true)

private func hint(_ text: String, _ bytes: UInt8...) -> MeshRepeaterHint {
    MeshRepeaterHint(bytes: Data(bytes), text: text)
}

@Suite
struct PeerVerbTests {
    @Test func capabilitiesDecideTheVerbsNotTheRole() {
        // A chat device that also repeats gets Neighbors.
        #expect(
            PeerVerb.offered(for: node(capabilities: [.textMessages, .repeater], role: .chat), availability: everything)
                == [.message, .ping, .neighbors, .manage]
        )
        // A repeater that says nothing of text gets no Message.
        #expect(
            PeerVerb.offered(for: node(capabilities: [.repeater, .telemetry], role: .repeater), availability: everything)
                == [.ping, .neighbors, .manage]
        )
        #expect(
            PeerVerb.offered(for: node(capabilities: [.mobile, .textMessages]), availability: everything)
                == [.message, .ping, .manage]
        )
    }

    @Test func aNodeWithNoAdvertisementKeepsEveryVerbAndLeadsWithIdentify() {
        #expect(
            PeerVerb.offered(for: node(role: .unknown), availability: everything)
                == [.identify, .message, .ping, .neighbors, .manage]
        )
    }

    @Test func anAdvertisementNamingNoCapabilitiesRulesOutTheirVerbs() {
        #expect(
            PeerVerb.offered(for: node(capabilities: []), availability: everything)
                == [.ping, .manage]
        )
    }

    @Test func theCompanionRadioOffersPingAndManageAlone() {
        #expect(
            PeerVerb.offered(for: node(systemRole: .companionRadio), availability: everything)
                == [.ping, .manage]
        )
    }

    @Test func nothingWiredMeansNoTiles() {
        #expect(PeerVerb.offered(for: node(), availability: PeerVerb.Availability()).isEmpty)
    }
}

@Suite
struct PingRouteTests {
    // The mockup's repeaters, as the core renders their hints.
    private static let spencer = Data([0x9A, 0x01])
    private static let sevenN = Data([0x7E, 0x02])
    private static let gillespie = Data([0x6B, 0x03])
    private static let pisgah = Data([0x5C, 0x04])
    private static let baldHill = Data([0x4D, 0x05])

    private func signal(_ rssi: Int16?, _ snr: Int16?) -> MobileTraceSignalRecord {
        MobileTraceSignalRecord(rssiDbm: rssi, snrCentibels: snr)
    }

    private func leg(
        _ hopCount: UInt8?,
        _ hints: [Data],
        _ trace: [MobileTraceSignalRecord] = [],
        truncated: Bool = false,
        last: (Int16?, Int16?) = (-97, 65)
    ) -> MobileMeshPingLegRecord {
        MobileMeshPingLegRecord(
            hopCount: hopCount,
            routeHints: hints,
            traceSignal: trace,
            truncated: truncated,
            rssiDbm: last.0,
            snrCentibels: last.1
        )
    }

    /// Lay out both legs with the core's own algorithm.
    private func route(back: MobileMeshPingLegRecord, out: MobileMeshPingLegRecord?) -> PingRoute {
        PingRoute(pingPath(back: back, out: out))
    }

    /// The way back over Spencer Butte and 7N, as boards 1, 4 and 5 draw it.
    private var backOverTwo: MobileMeshPingLegRecord {
        leg(3, [Self.spencer, Self.sevenN], [signal(-108, -25), signal(-101, 80)])
    }

    private func repeaterBytes(_ route: PingRoute) -> [Data?] {
        route.rows.map {
            if case let .repeater(hint) = $0.stop { hint.bytes } else { nil }
        }
    }

    private func ties(_ route: PingRoute) -> [String] {
        route.rows.map { ($0.out ? "o" : "-") + ($0.back ? "b" : "-") }
    }

    private func reply(_ path: PingRoute, milliseconds: UInt64? = 1_400, viaRouteRetry: Bool = false) -> PeerPingReply {
        PeerPingReply(
            roundTripMilliseconds: milliseconds,
            hopCount: path.backHops.map(UInt8.init),
            rssiDBm: -97,
            signalToNoiseCentibels: 65,
            linkQuality: nil,
            viaRouteRetry: viaRouteRetry,
            path: path
        )
    }

    @Test func board1TheSamePathBothWaysSharesEveryRow() {
        let path = route(
            back: backOverTwo,
            out: leg(3, [Self.spencer, Self.sevenN], [signal(-104, 35), signal(-110, -40)], last: (-99, 70))
        )
        #expect(repeaterBytes(path) == [nil, Self.spencer, Self.sevenN, nil])
        #expect(ties(path) == ["ob", "ob", "ob", "ob"])
        #expect(path.outReported)
        #expect(path.outHops == 3 && path.backHops == 3)
        #expect(path.hops.map { TwoWayPathRail.hopIdentifier($0) } == [
            "ping.hop.out.1", "ping.hop.out.2", "ping.hop.out.3",
            "ping.hop.back.1", "ping.hop.back.2", "ping.hop.back.3",
        ])
        // Each hop sits in the gap just before the stop that heard it.
        #expect(path.hop(.out, inGap: 1)?.number == 1)
        #expect(path.hop(.back, inGap: 1)?.number == 3)
        #expect(path.hop(.out, inGap: 3)?.reading == .heard(MeshLegSignal(rssiDBm: -99, signalToNoiseCentibels: 70)))
        #expect(path.hop(.back, inGap: 1)?.reading == .heard(MeshLegSignal(rssiDBm: -97, signalToNoiseCentibels: 65)))
        for gap in 1...3 {
            #expect(path.railStyle(.out, gap: gap) == .solid)
            #expect(path.railStyle(.back, gap: gap) == .solid)
        }
        #expect(path.unreportedMarkGap == nil)
        #expect(path.lostLabelGap(.out) == nil && path.lostLabelGap(.back) == nil)
    }

    @Test func board2DifferentPathsGetRowsOfTheirOwn() {
        let path = route(
            back: leg(5, [Self.spencer, Self.pisgah, Self.baldHill, Self.sevenN]),
            out: leg(4, [Self.spencer, Self.gillespie, Self.sevenN], last: (-99, 70))
        )
        #expect(repeaterBytes(path) == [nil, Self.spencer, Self.gillespie, Self.pisgah, Self.baldHill, Self.sevenN, nil])
        #expect(ties(path) == ["ob", "ob", "o-", "-b", "-b", "ob", "ob"])
        // Back hop 4 was heard by Spencer Butte, so it sits just under it,
        // not beside Gillespie Butte, which the way back never crossed.
        let four = path.hops.first { $0.direction == .back && $0.number == 4 }
        #expect(four?.heardBy == 1 && four?.gap == 2)
        // The footer's hints cover both legs.
        #expect(path.hints.map(\.bytes) == [Self.spencer, Self.gillespie, Self.pisgah, Self.baldHill, Self.sevenN])
        // A row one way crossed is set beside that way's rail.
        #expect(path.rows.map(\.oneWay) == [nil, nil, .out, .back, .back, nil, nil])
    }

    @Test func board3WaitingDotsBothRails() {
        let path = PingRoute.waiting()
        #expect(path.rows.map(\.stop) == [.phone, .peer])
        #expect(path.hops.isEmpty)
        #expect(path.railStyle(.out, gap: 1) == .unknown)
        #expect(path.railStyle(.back, gap: 1) == .unknown)
        #expect(path.unreportedMarkGap == nil)
        #expect(PingRoute.timedOut().answer == .timedOut)
        #expect(PingRoute.timedOut().railStyle(.back, gap: 1) == .unknown)
    }

    @Test func board4APlainAckLeavesTheWayOutUnreported() {
        let path = route(back: backOverTwo, out: nil)
        #expect(!path.outReported)
        #expect(ties(path) == ["ob", "-b", "-b", "ob"])
        #expect(path.hops.allSatisfy { $0.direction == .back })
        #expect((1...3).allSatisfy { path.railStyle(.out, gap: $0) == .unknown })
        #expect((1...3).allSatisfy { path.railStyle(.back, gap: $0) == .solid })
        #expect(path.unreportedMarkGap == 2)
        // With the way out unreported, every repeater stands beside the way
        // back's rail; the path's ends never leave the middle.
        #expect(path.rows.map(\.oneWay) == [nil, .back, .back, nil])

        let ack = reply(path)
        #expect(PingSheet.earlierSpoken(ack, locale: english) == "1.4 sec, 3 hops back")
    }

    @Test func board5TheRetrysWayOutGetsItsOwnRow() {
        let path = route(
            back: backOverTwo,
            out: leg(4, [Self.spencer, Self.baldHill, Self.sevenN], last: (-99, 70))
        )
        #expect(repeaterBytes(path) == [nil, Self.spencer, Self.baldHill, Self.sevenN, nil])
        #expect(ties(path)[2] == "o-")
        // Back hop 1, from the peer into 7N, crosses Bald Hill's row to the
        // gap just under 7N's.
        #expect(path.hop(.back, inGap: 4)?.number == 1)
        #expect(path.outHops == 4 && path.backHops == 3)
    }

    @Test func board6HintsOnlyAndABridgedHop() {
        let path = route(
            back: leg(3, [Self.spencer, Self.sevenN], [signal(nil, nil), signal(-101, 80)]),
            out: leg(3, [Self.spencer, Self.sevenN], last: (-99, 70))
        )
        let out = path.hops.filter { $0.direction == .out }.map(\.reading)
        #expect(out == [.none, .none, .heard(MeshLegSignal(rssiDBm: -99, signalToNoiseCentibels: 70))])
        let intoSpencer = path.hops.first { $0.direction == .back && $0.heardBy == 1 }
        #expect(intoSpencer?.reading == .bridged)
    }

    @Test func board7ATruncatedWayOutCountsItsLostRepeaters() {
        let path = route(
            back: leg(4, [Self.spencer, Self.pisgah, Self.sevenN], [signal(-103, 20), signal(-98, 55), signal(-101, 80)]),
            out: leg(4, [Self.sevenN], [signal(-110, -10)], truncated: true, last: (-99, 70))
        )
        #expect(path.outLost == PingRoute.Lost(fromRow: 0, toRow: 3, unnamed: 2))
        #expect(path.backLost == nil)
        #expect((1...3).allSatisfy { path.railStyle(.out, gap: $0) == .lost })
        #expect(path.railStyle(.out, gap: 4) == .solid)
        #expect(path.lostLabelGap(.out) == 3)
        // The hop into 7N came from a repeater nobody named.
        #expect(path.hops.filter { $0.direction == .out }.map(\.number) == [4])
    }

    @Test func aTruncatedWayBackLosesThePeerEnd() throws {
        let path = route(back: leg(4, [Self.spencer], [signal(-108, -25)], truncated: true), out: nil)
        let lost = try #require(path.backLost)
        #expect(lost.toRow == path.rows.count - 1)
        #expect(path.lostLabelGap(.back) == lost.fromRow + 1)
        #expect(path.railStyle(.back, gap: path.rows.count - 1) == .lost)
    }

    @Test func theResultAndEarlierRowsGiveBothCounts() {
        let path = route(
            back: backOverTwo,
            out: leg(3, [Self.spencer, Self.sevenN], last: (-99, 70))
        )
        let answered = reply(path, milliseconds: 1_310)
        #expect(PingSheet.earlierSpoken(answered, locale: english) == "1.3 sec, 3 hops out, 3 hops back")
        #expect(PingSheet.hopsSpoken(1, .out, locale: english) == "1 hop out")
        #expect(PingSheet.hopsSpoken(3, .back, locale: english) == "3 hops back")
    }

    @Test func aRetryIsSpokenInAnEarlierRow() {
        let path = route(
            back: backOverTwo,
            out: leg(4, [Self.spencer, Self.baldHill, Self.sevenN], last: (-99, 70))
        )
        let retried = reply(path, milliseconds: 2_100, viaRouteRetry: true)
        #expect(PingSheet.earlierSpoken(retried, locale: english) == "Answered on retry, 2.1 sec, 4 hops out, 3 hops back")
    }

    @MainActor @Test func aKnownWayOutStandsWithoutTheWayBack() {
        var path = route(
            back: backOverTwo,
            out: leg(3, [Self.spencer, Self.sevenN], last: (-99, 70))
        )
        path.backHops = nil
        let answered = reply(path, milliseconds: nil)
        #expect(PingSheet.legHops(answered) == (out: 3, back: nil))
        #expect(PingSheet.earlierText(answered) != nil)
        #expect(PingSheet.earlierSpoken(answered, locale: english) == "3 hops out")

        path.outHops = nil
        #expect(PingSheet.earlierText(reply(path, milliseconds: nil)) == nil)
    }

    @Test func eachHopIsSpokenWithWhatHeardIt() {
        let heard = PingRoute.Hop(
            direction: .out, number: 2, heardBy: 2, gap: 2,
            reading: .heard(MeshLegSignal(rssiDBm: -110, signalToNoiseCentibels: -40))
        )
        #expect(
            TwoWayPathRail.spokenHop(heard, heardBy: "Spencer Butte", locale: english)
                == "Out, hop 2, heard by Spencer Butte. -110 dBm · SNR -4.0 dB"
        )
        let bridged = PingRoute.Hop(direction: .back, number: 2, heardBy: 1, gap: 2, reading: .bridged)
        #expect(TwoWayPathRail.spokenHop(bridged, heardBy: "9v*", locale: english) == "Back, hop 2, heard by 9v*. Bridged")
        let bare = PingRoute.Hop(direction: .back, number: nil, heardBy: 1, gap: 2, reading: .none)
        #expect(TwoWayPathRail.spokenHop(bare, heardBy: "9v*", locale: english) == "Back, heard by 9v*. No reading")
    }
}

@Suite
struct RouteLegTests {
    @Test func aSourceRouteNumbersItsLegs() {
        let route = PeerRoute(
            kind: .source,
            hints: [hint("BtC", 1, 2), hint("7N*", 3, 4)],
            hopCount: 3,
            floodHops: nil,
            floodRegions: []
        )
        #expect(RouteScreen.legs(for: route) == [.numbered(1), .numbered(2), .numbered(3)])
    }

    @Test func aFloodRouteIsOneDashedStretch() {
        let route = PeerRoute(kind: .flood, hints: [], hopCount: 3, floodHops: 2, floodRegions: [])
        #expect(RouteScreen.legs(for: route) == [.unnamed(count: 2)])
        #expect(RouteScreen.legs(for: .unknown) == [.pending])
    }
}

@Suite
struct SolicitVantageTests {
    /// The route's one repeater.
    private let routeHint = RepeaterHintRecord(bytes: Data([5, 6]), text: "BtC")
    /// The peer's repeater hint: the first two bytes of its key, as the core
    /// derives it.
    private let peerHint = RepeaterHintRecord(bytes: Data([1, 2]), text: "Rm7")

    private func route(_ vantage: MobileAppDiscoveryVantageRecord?) -> PeerRoute {
        PeerRoute(MobileAppRouteRecord(
            kind: .source,
            hints: [routeHint],
            hopCount: 2,
            floodHops: nil,
            floodRegions: [],
            holdRemainingMs: nil,
            holdFloodHops: nil,
            fallbackAcks: 0,
            confirmedAgeMs: nil,
            candidate: nil,
            discoveryVantage: vantage
        ))
    }

    @Test func anAskThatStopsShortNamesWhereItLands() throws {
        // The core sends the route's hints alone when the peer is not known
        // to repeat.
        let stops = route(MobileAppDiscoveryVantageRecord(
            repeaters: [routeHint],
            landsAtPeer: false,
            evidence: .unknown
        ))
        let vantage = try #require(SolicitVantage(peer: node(), vantage: stops.discoveryVantage))
        #expect(vantage.repeaters == [Data([5, 6])])
        #expect(vantage.landingRepeater == hint("BtC", 5, 6))
        #expect(!vantage.landsAtPeer)
        #expect(vantage.evidence == .unknown)
        #expect(vantage.peerAddress == node().identity.canonicalAddress)
    }

    @Test func anAskAimedAtThePeerHasNoLandingRepeater() throws {
        // The core sends the route's hints and then the peer's own.
        let lands = route(MobileAppDiscoveryVantageRecord(
            repeaters: [routeHint, peerHint],
            landsAtPeer: true,
            evidence: .yes
        ))
        let vantage = try #require(SolicitVantage(peer: node(), vantage: lands.discoveryVantage))
        #expect(vantage.repeaters == [Data([5, 6]), node().identity.hint.bytes.prefix(2)])
        #expect(vantage.landingRepeater == nil)
        #expect(vantage.landsAtPeer)
        #expect(vantage.evidence == .yes)
    }

    @Test func aRepeaterAtTheEndOfAFullPathStopsOneShort() throws {
        // A peer known to repeat whose route already holds 15 hints: the
        // core cannot add the peer's own, so the ask lands one short.
        let hints = (0..<15).map { RepeaterHintRecord(bytes: Data([0x10, UInt8($0)]), text: "h\($0)") }
        let full = route(MobileAppDiscoveryVantageRecord(
            repeaters: hints,
            landsAtPeer: false,
            evidence: .yes
        ))
        let vantage = try #require(SolicitVantage(peer: node(), vantage: full.discoveryVantage))
        #expect(vantage.repeaters.count == 15)
        #expect(vantage.landingRepeater == hint("h14", 0x10, 14))
        #expect(!vantage.landsAtPeer)
        #expect(vantage.evidence == .yes)
    }

    @Test func noVantageFromTheCoreOffersNoAsk() {
        #expect(SolicitVantage(peer: node(), vantage: route(nil).discoveryVantage) == nil)
        #expect(SolicitVantage(peer: node(), vantage: PeerRoute.unknown.discoveryVantage) == nil)
    }
}

@Suite
struct PresentationTests {
    @Test func addressesAreGroupedInFours() {
        let grouped = CanonicalAddressView.grouped("Rm7qHU2XmNkfXVGRHxTmN4PkLhoRQMVqktxmuQWY8Jfy")
        #expect(grouped == "Rm7q HU2X mNkf XVGR HxTm N4Pk LhoR QMVq ktxm uQWY 8Jfy")
        #expect(grouped.replacingOccurrences(of: " ", with: "") == "Rm7qHU2XmNkfXVGRHxTmN4PkLhoRQMVqktxmuQWY8Jfy")
    }

    @Test func signalReadingsFollowTheLocale() {
        #expect(
            SignalPresentation.readingText(rssiDBm: -97, snrCentibels: 65, locale: english)
                == "-97 dBm · SNR 6.5 dB"
        )
        #expect(SignalPresentation.snrText(6.5, locale: german) == "SNR 6,5 dB")
        #expect(SignalPresentation.readingText(rssiDBm: nil, snrCentibels: nil, locale: english) == nil)
    }

    @Test func signalBarsFollowSignalToNoise() {
        #expect(SignalPresentation.bars(rssiDBm: -97, snrDecibels: 6.5) == 3)
        #expect(SignalPresentation.bars(rssiDBm: -108, snrDecibels: -2.5) == 1)
        #expect(SignalPresentation.bars(rssiDBm: -85, snrDecibels: nil) == 4)
        #expect(SignalPresentation.bars(rssiDBm: nil, snrDecibels: nil) == nil)
    }

    @Test func hopCountsArePluralized() {
        #expect(RoutePresentation.hopsText(1, locale: english) == "1 hop")
        #expect(RoutePresentation.hopsText(3, locale: english) == "3 hops")
    }

    @Test func routeBriefsStayShort() {
        let source = PeerRoute(kind: .source, hints: [hint("BtC", 1, 2)], hopCount: 2, floodHops: nil, floodRegions: [])
        #expect(RoutePresentation.briefText(source, locale: english) == "2 hops")
        #expect(RoutePresentation.briefText(.unknown, locale: english) == "Flood")
        #expect(RoutePresentation.briefText(.unavailable, locale: english) == "—")
        var held = source
        held.holdUntil = .now.addingTimeInterval(60)
        #expect(RoutePresentation.briefText(held, locale: english) == "Manual")
    }

    @Test func discoverWaitsRoundUpToWholeSeconds() {
        func footer(_ wait: Duration, askedHere: Bool = false) -> String? {
            DiscoverPeersView.waitFooter(wait: wait, askedHere: askedHere, locale: english)
        }
        #expect(footer(.zero) == nil)
        #expect(footer(.milliseconds(200)) == "Ask again in 1 sec.")
        #expect(footer(.seconds(40)) == "Ask again in 40 sec.")
        #expect(footer(.milliseconds(39_001)) == "Ask again in 40 sec.")
        #expect(footer(.seconds(40), askedHere: true) == "Asked—replies appear below. Ask again in 40 sec.")
    }

    @Test func cellSizesUseTheLocalesNumbers() {
        #expect(LocationPresentation.cellSizeText(meters: 611, locale: english) == "611 m")
        #expect(LocationPresentation.cellSizeText(meters: 4.5, locale: german) == "4,5 m")
        #expect(LocationPresentation.cellSizeText(meters: 9_800, locale: english) == "9.8 km")
        #expect(LocationPresentation.cellSizeText(meters: 2_505_000, locale: english) == "2,505 km")
        #expect(LocationPresentation.cellSizeText(meters: 0.15, locale: english) == "15 cm")
    }

    @Test func agesSayJustNowThenWholeUnits() {
        let since = Date(timeIntervalSinceReferenceDate: 0)
        func age(_ seconds: TimeInterval) -> String {
            AgePresentation.text(since: since, now: since.addingTimeInterval(seconds), locale: english)
        }
        #expect(age(3) == "just now")
        #expect(age(59) == "just now")
        // The system words the units, and its wording differs between iOS
        // releases, so what is checked is that an age rounds down to a
        // whole unit.
        #expect(age(179) == age(120))
        #expect(age(179) != age(180))
        #expect(age(3 * 3_600 + 59 * 60) == age(3 * 3_600))
        #expect(age(3 * 3_600 + 59 * 60) != age(4 * 3_600))
        // A clock a little behind the node's still reads as now.
        #expect(age(-5) == "just now")
    }

    @Test func compactAgesSayNowThenNarrowWholeUnits() {
        let since = Date(timeIntervalSinceReferenceDate: 0)
        func age(_ seconds: TimeInterval, _ style: AgeStyle = .compact) -> String {
            AgePresentation.text(since: since, now: since.addingTimeInterval(seconds), style: style, locale: english)
        }
        #expect(age(0) == "now")
        #expect(age(59) == "now")
        // A stamp a hair ahead of this phone's clock: never "in 0s".
        #expect(age(-0.4) == "now")
        #expect(age(-30) == "now")
        #expect(age(3_600) == "1h ago")
        #expect(age(3_600 + 59 * 60) == age(3_600))
        #expect(age(3_600) != age(3_600, .standard))
    }

    @Test func agesRedrawOnlyWhenTheirWordsChange() {
        let since = Date(timeIntervalSinceReferenceDate: 0)
        func next(_ seconds: TimeInterval) -> TimeInterval {
            AgePresentation.nextChange(since: since, after: since.addingTimeInterval(seconds))
                .timeIntervalSince(since)
        }
        #expect(next(3) == 60)
        #expect(next(60) == 120)
        #expect(next(150) == 180)
        #expect(next(3_600) == 7_200)
        #expect(next(90_000) == 172_800)
    }

    @Test func bearingsRunClockwiseFromNorth() {
        let east = LocationPresentation.bearingDegrees(fromLatitude: 0, longitude: 0, toLatitude: 0, longitude: 1)
        let north = LocationPresentation.bearingDegrees(fromLatitude: 0, longitude: 0, toLatitude: 1, longitude: 0)
        let southwest = LocationPresentation.bearingDegrees(fromLatitude: 1, longitude: 1, toLatitude: 0, longitude: 0)
        #expect(abs(east - 90) < 0.01)
        #expect(abs(north) < 0.01)
        #expect(abs(southwest - 225) < 0.1)
        #expect(LocationPresentation.compassText(degrees: 44, locale: english) == "northeast")
        #expect(LocationPresentation.compassText(degrees: 350, locale: english) == "north")
    }
}

@Suite
struct CoreLimitsTests {
    @Test func settingsNeverStoredStartAtTheCoresValues() {
        let limits = mobileLimits()
        #expect(CoreLimits.current == limits)
        #expect(CoreLimits.floodHops(stored: nil) == limits.recommendedFloodHops)
        #expect(CoreLimits.beaconFloodHops(stored: nil) == limits.recommendedBeaconFloodHops)
        #expect(CoreLimits.locationPrecision(stored: nil) == limits.defaultLocationPrecision)
    }

    @Test func storedSettingsAreKeptAndUnusableOnesStartOver() {
        let limits = mobileLimits()
        #expect(CoreLimits.floodHops(stored: 12) == 12)
        #expect(CoreLimits.beaconFloodHops(stored: 0) == 0)
        #expect(CoreLimits.locationPrecision(stored: 3) == 3)
        #expect(CoreLimits.floodHops(stored: -1) == limits.recommendedFloodHops)
        #expect(CoreLimits.beaconFloodHops(stored: 256) == limits.recommendedBeaconFloodHops)
    }

    @Test func intervalPickersOfferTheCoresChoicesInsideItsRange() {
        let limits = mobileLimits()
        #expect(advertisementIntervalChoices == limits.advertIntervalChoicesS)
        #expect(beaconIntervalChoices == limits.beaconIntervalChoicesS)
        for seconds in advertisementIntervalChoices + beaconIntervalChoices where seconds != 0 {
            #expect((limits.minAnnounceIntervalS...limits.maxAnnounceIntervalS).contains(seconds))
        }
        #expect(formattedAnnouncementInterval(0, locale: english) == "Off")
        #expect(formattedAnnouncementInterval(4 * 3_600, locale: english) == "Every 4 hours")
        #expect(formattedAnnouncementInterval(1_200, locale: english) == "Every 20 minutes")
    }
}
