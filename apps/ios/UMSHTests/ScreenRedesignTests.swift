import Foundation
import Testing
import UMSHMobileCore
@testable import UMSH

// The pure rules behind the Add Peer, Companion Radio, and code-scanning
// screens: what a radar tap does, how link states group into the
// connection steps, which vetted profile a radio is on, and what a
// scanned code is.

@Suite
struct RadioDetailPresentationTests {
    @Test func linkStatesGroupIntoThreeSteps() {
        let connect: [RadioLinkState] = [.scanning, .connecting, .pairing, .reconnecting]
        let sync: [RadioLinkState] = [.attaching, .synchronizing, .awaitingHost, .provisioning]
        let ready: [RadioLinkState] = [.attached, .ready]
        let none: [RadioLinkState] = [
            .idle, .unavailable, .discovered, .waitingForRadio, .configuring, .disconnecting, .failed,
        ]
        for state in connect { #expect(state.connectionStep == .connect, "\(state)") }
        for state in sync { #expect(state.connectionStep == .sync, "\(state)") }
        for state in ready { #expect(state.connectionStep == .ready, "\(state)") }
        for state in none { #expect(state.connectionStep == nil, "\(state)") }
    }

    @Test func aRefusedHostReadsAsAFailure() {
        #expect(RadioPageMode(linkState: .awaitingHost, hasSavedRadio: true, hasProblem: true) == .failed)
        #expect(RadioPageMode(linkState: .awaitingHost, hasSavedRadio: true, hasProblem: false) == .connecting(.sync))
    }

    @Test func dutyCycleIsALocalePercentage() {
        #expect(formattedDutyCycle(UInt16.max) == (1.0).formatted(.percent.precision(.fractionLength(1))))
        #expect(formattedDutyCycle(0) == (0.0).formatted(.percent.precision(.fractionLength(2))))
    }

    @Test func onlyAnIdleLinkWithNoSavedRadioIsEmpty() {
        #expect(RadioPageMode(linkState: .idle, hasSavedRadio: false, hasProblem: false) == .empty)
        #expect(RadioPageMode(linkState: .idle, hasSavedRadio: true, hasProblem: false) == .disconnected)
        #expect(RadioPageMode(linkState: .scanning, hasSavedRadio: false, hasProblem: false) == .connecting(.connect))
        #expect(RadioPageMode(linkState: .waitingForRadio, hasSavedRadio: true, hasProblem: false) == .waiting)
        #expect(RadioPageMode(linkState: .configuring, hasSavedRadio: true, hasProblem: false) == .connected)
    }

    private func preset(_ id: String, khz: UInt32, bw: UInt32, sf: UInt8, cr: UInt8) -> RadioPresetRecord {
        RadioPresetRecord(
            id: id, name: id, frequencyKhz: khz, bandwidthHz: bw, spreadingFactor: sf, codingRateDenom: cr,
            transmitPowerDbm: 22, dutyCycleLimit: 0xFFFF, syncWord: 0x12, txPreambleSymbols: 16
        )
    }

    @Test func aPresetMatchesOnAllFourModulationValues() {
        let presets = [
            preset("a", khz: 910_525, bw: 62_500, sf: 7, cr: 5),
            preset("b", khz: 910_525, bw: 62_500, sf: 8, cr: 5),
        ]
        func match(_ khz: UInt32, _ bw: UInt32?, _ sf: UInt8?, _ cr: UInt8?) -> String? {
            RadioPresetNames.matchingPresetID(
                frequencyKHz: khz, bandwidthHz: bw, spreadingFactor: sf, codingRateDenominator: cr, in: presets
            )
        }
        #expect(match(910_525, 62_500, 7, 5) == "a")
        #expect(match(910_525, 62_500, 8, 5) == "b")
        #expect(match(910_525, 62_500, 7, 6) == nil)
        #expect(match(910_500, 62_500, 7, 5) == nil)
        #expect(match(910_525, 125_000, 7, 5) == nil)
        // A radio that did not report its modulation matches nothing.
        #expect(match(910_525, nil, 7, 5) == nil)
    }

    @Test func everyVettedPresetMatchesAProfileWithItsOwnModulation() {
        let presets = RadioPresetNames.vetted
        for preset in presets {
            let id = RadioPresetNames.matchingPresetID(
                frequencyKHz: preset.frequencyKhz, bandwidthHz: preset.bandwidthHz,
                spreadingFactor: preset.spreadingFactor, codingRateDenominator: preset.codingRateDenom, in: presets
            )
            let matched = try? #require(presets.first { $0.id == id })
            #expect(matched?.frequencyKhz == preset.frequencyKhz, "\(preset.id)")
            #expect(matched?.bandwidthHz == preset.bandwidthHz, "\(preset.id)")
            #expect(matched?.spreadingFactor == preset.spreadingFactor, "\(preset.id)")
            #expect(matched?.codingRateDenom == preset.codingRateDenom, "\(preset.id)")
        }
    }

    @Test func everyVettedPresetHasAnAppName() {
        for preset in RadioPresetNames.vetted {
            #expect(RadioPresetNames.name(id: preset.id) != nil, "\(preset.id)")
        }
    }
}

@Suite
struct MeetGestureTests {
    private static func device(_ id: UInt32, model: UInt16 = 0, asks: Bool = false) -> MobileMeetDeviceRecord {
        MobileMeetDeviceRecord(id: id, model: model, colorRgb: 0x112233, nearness: nil, asks: asks)
    }

    private static func state(
        devices: [MobileMeetDeviceRecord],
        device: MobileMeetDeviceRecord? = nil,
        exchange: MobileMeetExchange
    ) -> MobileMeetStateRecord {
        MobileMeetStateRecord(
            ownColorRgb: 0xFFAA00, devices: devices, device: device, exchange: exchange,
            askers: devices.filter(\.asks).map(\.id), askEnded: nil
        )
    }

    @Test func tappingWhileIdleAsksOrAccepts() {
        // Whether the device is asking is the core's to tell: one call
        // either asks it or accepts it.
        #expect(MeetGesture.forTap(on: 7, while: .idle) == .ask(7))
    }

    @Test func tappingTheAskedDeviceWithdrawsAndAnotherAsksInstead() {
        #expect(MeetGesture.forTap(on: 7, while: .asking(device: Self.device(7))) == .withdraw)
        #expect(MeetGesture.forTap(on: 8, while: .asking(device: Self.device(7))) == .ask(8))
    }

    @Test func tapsAreIgnoredWhileOpeningInAnAttemptOrOver() {
        let states: [MobileMeetExchange] = [
            .closed, .opening,
            .accepted(device: Self.device(7)),
            .comparing(device: Self.device(7), code: 123_456, sent: false),
            .ended(reason: .notNow), .ended(reason: .timedOut),
            .exchanged(contact: MobileMeetContactRecord(peerAddress: "p", identityBundle: Data(), signed: false)),
        ]
        for state in states {
            #expect(MeetGesture.forTap(on: 7, while: state) == .ignore)
            #expect(MeetGesture.forTap(on: 8, while: state) == .ignore)
        }
    }

    @Test func everyAskingDeviceIsDrawnAsking() {
        let state = Self.state(
            devices: [Self.device(1, asks: true), Self.device(2), Self.device(3, asks: true)],
            exchange: .idle
        )
        #expect(MeetRadarContent.entries(for: state).map(\.role) == [.asking, .listed, .asking])
    }

    @Test func askersAndTheAskedDeviceShowAtOnce() {
        let state = Self.state(
            devices: [Self.device(1, asks: true), Self.device(7)],
            device: Self.device(7), exchange: .asking(device: Self.device(7))
        )
        #expect(MeetRadarContent.entries(for: state).map(\.role) == [.asking, .awaited])
    }

    @Test func theAttemptsDeviceIsDrawnAfterItsRowAgesOut() {
        let state = Self.state(
            devices: [Self.device(1)],
            device: Self.device(7), exchange: .comparing(device: Self.device(7), code: 1, sent: false)
        )
        let entries = MeetRadarContent.entries(for: state)
        #expect(entries.map(\.id) == [1, 7])
        #expect(entries.map(\.role) == [.listed, .awaited])
    }

    @Test func aListedDeviceTakesTheAttemptsRole() {
        let state = Self.state(
            devices: [Self.device(1), Self.device(7)],
            device: Self.device(7), exchange: .accepted(device: Self.device(7))
        )
        #expect(MeetRadarContent.entries(for: state).map(\.role) == [.listed, .awaited])
    }

    @Test func captionsNameOneAskerAndPointAtSeveral() {
        func caption(_ roles: [MeetRadarRole], reduceMotion: Bool = false) -> String {
            let entries = roles.enumerated().map { index, role in
                MeetRadarEntry(device: Self.device(UInt32(index + 1)), role: role)
            }
            return String(MeetRadarContent.caption(for: entries, reduceMotion: reduceMotion).characters)
        }
        let one = caption([.listed, .asking])
        let several = caption([.asking, .asking])
        let waiting = caption([.awaited, .listed])
        #expect(Set([one, several, waiting, caption([.listed])]).count == 4)
        // Someone asking outranks this phone's own wait: only a tap answers.
        #expect(caption([.awaited, .asking]) == one)
        #expect(caption([.awaited, .asking, .asking]) == several)
        #expect(caption([.asking, .asking], reduceMotion: true) != several)
        #expect(caption([.listed, .asking], reduceMotion: true) == one)
    }

    @Test func aTimeoutBlamesNoOne() {
        // The core also times out a step this phone's own holder never took.
        let named = MeetRadarContent.endingNotice(.timedOut, device: Self.device(7))
        #expect(named == MeetRadarContent.endingNotice(.timedOut, device: nil))
        #expect(!named.contains(MeetModels.bundled.name(model: 0)))
    }

    @Test func sessionColorsAreNamedByHue() {
        #expect(MeetColorName.name(rgb: 0xFF0000) == "red")
        #expect(MeetColorName.name(rgb: 0xFF9500) == "orange")
        #expect(MeetColorName.name(rgb: 0x34C759) == "green")
        #expect(MeetColorName.name(rgb: 0x007AFF) == "blue")
        #expect(MeetColorName.name(rgb: 0xAF52DE) == "purple")
        #expect(MeetColorName.name(rgb: 0x8E8E93) == "gray")
    }

    @Test func radarAnglesKeepClearOfEachOther() {
        var taken: [Double] = []
        // Greedy placement always finds room for four.
        for id in UInt32(1)...4 {
            taken.append(MeetRadarLayout.angle(for: id, avoiding: taken))
        }
        for (i, a) in taken.enumerated() {
            for b in taken[(i + 1)...] {
                let difference = abs(a - b).truncatingRemainder(dividingBy: 360)
                #expect(min(difference, 360 - difference) >= MeetRadarLayout.separation)
            }
        }
    }
}

@Suite
struct ScannedCodeTests {
    /// A node link for a real key, read the way the core reads a hex key.
    private static func nodeAddress() throws -> String {
        try inspectPeerIdentity(input: String(repeating: "ab", count: 32)).canonicalAddress
    }

    @Test func aNodeLinkIsANodeWithItsAddress() throws {
        let address = try Self.nodeAddress()
        #expect(ScannedCode("umsh:n:\(address)") == .node(link: "umsh:n:\(address)", address: address))
        #expect(ScannedCode("  umsh:n:\(address)\n") == .node(link: "umsh:n:\(address)", address: address))
    }

    @Test func groupLinksAreGroupsIncludingTheDeprecatedSpellings() {
        #expect(ScannedCode("umsh:gs:Public") == .group(link: "umsh:gs:Public"))
        #expect(ScannedCode("umsh:cs:Public") == .group(link: "umsh:cs:Public"))
        let key = "umsh:gk:4LrFpcVdqA9LrfxgUz6zE6iUMoWiZVqU2PUVFN5D4y7d"
        #expect(ScannedCode(key) == .group(link: key))
    }

    @Test func bareAddressesNamesAndBrokenLinksAreNotCodes() throws {
        #expect(ScannedCode(try Self.nodeAddress()) == .unknown)
        #expect(ScannedCode(String(repeating: "ab", count: 32)) == .unknown)
        #expect(ScannedCode("Public") == .unknown)
        #expect(ScannedCode("https://umsh.dev") == .unknown)
        #expect(ScannedCode("umsh:n:notanaddress") == .unknown)
        #expect(ScannedCode("") == .unknown)
    }

    @Test func openedLinksSortByTheSameRule() {
        #expect(ScannedCode.kind(of: "umsh:gk:anything") == .group)
        #expect(ScannedCode.kind(of: "UMSH:gs:Public") == .group)
        #expect(ScannedCode.kind(of: "umsh:n:anything") == .node)
    }

    @Test func aScanLeadsToThePreviewThePageOrJoinGroup() throws {
        let address = try Self.nodeAddress()
        let link = "umsh:n:\(address)"
        let identity = MeshPublicIdentity(canonicalAddress: address, hint: MeshNodeHint(bytes: Data([1, 2, 3]), text: "T"))
        var saved = PeerSummary(id: 1, identity: identity, alias: nil, advertisedName: nil, systemRole: nil, storedRole: .chat)
        let code = ScannedCode.node(link: link, address: address)

        #expect(AddPeerScanRoute.destination(for: code, ownAddress: nil, peer: { _ in nil }) == .enterAddress(link))
        #expect(AddPeerScanRoute.destination(for: code, ownAddress: nil, peer: { _ in saved }) == .peer(saved))
        saved.isSaved = false
        #expect(AddPeerScanRoute.destination(for: code, ownAddress: nil, peer: { _ in saved }) == .enterAddress(link))
        #expect(AddPeerScanRoute.destination(for: code, ownAddress: address, peer: { _ in nil }) == nil)
        #expect(AddPeerScanRoute.destination(for: .group(link: "umsh:gs:Public"), ownAddress: nil, peer: { _ in nil }) == .joinGroup("umsh:gs:Public"))
        #expect(AddPeerScanRoute.destination(for: .unknown, ownAddress: nil, peer: { _ in nil }) == nil)
    }
}
