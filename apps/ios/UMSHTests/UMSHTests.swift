import CoreBluetooth
import Foundation
import SQLite3
import Testing
import UIKit
import UMSHMobileCore
@testable import UMSH

private enum TestFailure: Error { case unavailable }

private actor TestVault: IdentityVault {
    let stored: StoredIdentity
    var creations = 0
    var adoptions = 0
    init(_ stored: StoredIdentity) { self.stored = stored }
    func storedIdentity() -> StoredIdentity { stored }
    func createIdentity() throws -> LocalIdentitySnapshot {
        creations += 1
        return testIdentity
    }
    func adoptStoredIdentity() throws -> LocalIdentitySnapshot {
        adoptions += 1
        return testIdentity
    }
    func eraseIdentity() {}
}

private let testIdentity = LocalIdentitySnapshot(id: "test", publicIdentity: .init(
    canonicalAddress: "test", hint: .init(bytes: Data([1, 2, 3]), text: "Test")))

@Suite @MainActor
struct IdentityTests {
    @Test func unreadableStoreDoesNotAdoptOrReplaceIdentity() async throws {
        let vault = TestVault(.orphaned(testIdentity))
        let operations = IdentityOperations(vault: vault,
            knowsIdentity: { _ in throw TestFailure.unavailable }, persistName: { _, _ in })
        await #expect(throws: TestFailure.self) { try await operations.load() }
        #expect(await vault.adoptions == 0)
        #expect(await vault.creations == 0)
    }

    @Test func existingRecordsAuthorizeAdoption() async throws {
        let vault = TestVault(.orphaned(testIdentity))
        let operations = IdentityOperations(vault: vault, knowsIdentity: { _ in true }, persistName: { _, _ in })
        #expect(try await operations.load() == .ready(testIdentity, minted: false))
        #expect(await vault.adoptions == 1)
    }

    @Test func emptyStoreRequiresUserDecision() async throws {
        let vault = TestVault(.orphaned(testIdentity))
        let operations = IdentityOperations(vault: vault, knowsIdentity: { _ in false }, persistName: { _, _ in })
        #expect(try await operations.load() == .needsAdoption(testIdentity))
        #expect(await vault.adoptions == 0)
    }
}

private actor DraftWriter {
    var fails = true
    var saved: [String] = []
    func write(_ text: String) throws {
        if fails { throw TestFailure.unavailable }
        saved.append(text)
    }
    func allowWrites() { fails = false }
}

/// A draft store writing for "alice", the owner the tests' keys name.
@MainActor
private func aliceDrafts(
    _ write: @escaping @Sendable (ConversationDraftKey, String) async throws -> Void
) -> ConversationDraftStore {
    let drafts = ConversationDraftStore(write: write)
    drafts.owner = "alice"
    return drafts
}

@Suite @MainActor
struct DraftTests {
    @Test func failedWriteRetainsTextAndRetryPersistsIt() async throws {
        let writer = DraftWriter()
        let drafts = aliceDrafts { _, text in try await writer.write(text) }
        let key = ConversationDraftKey(owner: "alice", address: "umsh:a")
        let failed = await drafts.save("Do not lose this", for: key)
        if case .success = failed { Issue.record("Failed storage reported success") }
        #expect(drafts.pendingText(for: key) == "Do not lose this")
        await writer.allowWrites()
        try await drafts.save("Do not lose this", for: key).get()
        #expect(drafts.pendingText(for: key) == nil)
        #expect(await writer.saved == ["Do not lose this"])
    }

    @Test func cancelledCallerDoesNotStartWrite() async {
        let writer = DraftWriter()
        await writer.allowWrites()
        let drafts = aliceDrafts { _, text in try await writer.write(text) }
        let task = Task {
            withUnsafeCurrentTask { $0?.cancel() }
            return await drafts.save("canceled", for: .init(owner: "alice", address: "umsh:c"))
        }
        if case .failure(.cancelled) = await task.value {} else { Issue.record("Expected cancellation") }
        #expect(await writer.saved.isEmpty)
    }

    @Test func writesReachTheConversationTheyNamed() async throws {
        let written = Written()
        let drafts = aliceDrafts { key, text in await written.append(key.address, text) }
        try await drafts.save("to a", for: .init(owner: "alice", address: "umsh:a")).get()
        try await drafts.save("to b", for: .init(owner: "alice", address: "umsh:b")).get()
        #expect(await written.items == ["umsh:a: to a", "umsh:b: to b"])
    }

    @Test func settleWaitsForTheWriteUnderWay() async {
        let writer = DraftWriter()
        await writer.allowWrites()
        let (gate, open) = AsyncStream<Void>.makeStream()
        let drafts = aliceDrafts { _, text in
            for await _ in gate { break }
            try await writer.write(text)
        }
        let key = ConversationDraftKey(owner: "alice", address: "umsh:d")
        let saving = Task { await drafts.save("hello", for: key) }
        while drafts.pendingText(for: key) == nil { await Task.yield() }
        let settled = Task {
            await drafts.settle(key)
            return await writer.saved
        }
        open.yield()
        #expect(await settled.value == ["hello"])
        _ = await saving.value
    }

    @Test func aFlushAfterTheTapLeavesNoDraft() async throws {
        let writer = DraftWriter()
        await writer.allowWrites()
        let drafts = aliceDrafts { _, text in try await writer.write(text) }
        let key = ConversationDraftKey(owner: "alice", address: "umsh:e")
        await drafts.submit("hello", for: key)
        // The core writes the draft and clears it here; the debounce and the
        // flush on leaving come after.
        try await drafts.save("hello", for: key).get()
        #expect(await writer.saved.isEmpty)
        // Other text ends the rule, so the same words typed again are kept.
        try await drafts.save("hello again", for: key).get()
        try await drafts.save("hello", for: key).get()
        #expect(await writer.saved == ["hello again", "hello"])
    }

    @Test func aRefusedSendsWordsAreSavedAgain() async throws {
        let writer = DraftWriter()
        await writer.allowWrites()
        let drafts = aliceDrafts { _, text in try await writer.write(text) }
        let key = ConversationDraftKey(owner: "alice", address: "umsh:f")
        let submission = await drafts.submit("hello", for: key)
        drafts.withdraw(submission)
        try await drafts.save("hello", for: key).get()
        #expect(await writer.saved == ["hello"])
    }

    @Test func sentWordsHeldAsUnsavedAreForgotten() async {
        let drafts = aliceDrafts { _, _ in throw TestFailure.unavailable }
        let key = ConversationDraftKey(owner: "alice", address: "umsh:g")
        _ = await drafts.save("hello", for: key)
        #expect(drafts.pendingText(for: key) == "hello")
        let submission = await drafts.submit("hello", for: key)
        drafts.forget(submission)
        #expect(drafts.pendingText(for: key) == nil)
    }

    /// A failed write of a prefix of the sent words, the newer words'
    /// debounce dropped by the tap: the core's write of the sent text
    /// replaced it, so it does not come back.
    @Test func olderWordsHeldAsUnsavedAreForgotten() async {
        let (gate, open) = AsyncStream<Void>.makeStream()
        let drafts = aliceDrafts { _, _ in
            for await _ in gate { break }
            throw TestFailure.unavailable
        }
        let key = ConversationDraftKey(owner: "alice", address: "umsh:i")
        let saving = Task { await drafts.save("hel", for: key) }
        while drafts.pendingText(for: key) == nil { await Task.yield() }
        let submitting = Task { await drafts.submit("hello", for: key) }
        open.yield()
        let submission = await submitting.value
        _ = await saving.value
        #expect(drafts.pendingText(for: key) == "hel")
        drafts.forget(submission)
        #expect(drafts.pendingText(for: key) == nil)
    }

    /// Words typed while the send is under way are the composer's, whether
    /// their write is still going or failed.
    @Test func aFailedWriteSinceTheTapIsNotForgotten() async {
        let drafts = aliceDrafts { _, _ in throw TestFailure.unavailable }
        let key = ConversationDraftKey(owner: "alice", address: "umsh:j")
        _ = await drafts.save("hel", for: key)
        let submission = await drafts.submit("hello", for: key)
        _ = await drafts.save("hello!", for: key)
        drafts.forget(submission)
        #expect(drafts.pendingText(for: key) == "hello!")
    }

    /// A write made since the tap is under way: it stays, and the next one
    /// stays behind it.
    @Test func aWriteUnderWayIsNotForgotten() async {
        let writer = DraftWriter()
        await writer.allowWrites()
        let (gate, open) = AsyncStream<Void>.makeStream()
        let drafts = aliceDrafts { _, text in
            if text == "hello!" { for await _ in gate { break } }
            try await writer.write(text)
        }
        let key = ConversationDraftKey(owner: "alice", address: "umsh:h")
        let submission = await drafts.submit("hello", for: key)
        let first = Task { await drafts.save("hello!", for: key) }
        while drafts.pendingText(for: key) == nil { await Task.yield() }
        drafts.forget(submission)
        #expect(drafts.pendingText(for: key) == "hello!")
        let second = Task { await drafts.save("hellox", for: key) }
        while drafts.pendingText(for: key) != "hellox" { await Task.yield() }
        open.yield()
        _ = await (first.value, second.value)
        #expect(await writer.saved == ["hello!", "hellox"])
    }

    /// A write queued under one identity is not handed to the core once
    /// another is current.
    @Test func aWriteQueuedForAnotherOwnerIsDropped() async {
        let written = Written()
        let (gate, open) = AsyncStream<Void>.makeStream()
        let drafts = aliceDrafts { key, text in
            if text == "first" { for await _ in gate { break } }
            await written.append(key.address, text)
        }
        let key = ConversationDraftKey(owner: "alice", address: "umsh:i")
        let first = Task { await drafts.save("first", for: key) }
        while drafts.pendingText(for: key) == nil { await Task.yield() }
        let queued = Task { await drafts.save("queued", for: key) }
        while drafts.pendingText(for: key) != "queued" { await Task.yield() }
        drafts.owner = "bob"
        #expect(drafts.pendingText(for: key) == nil)
        open.yield()
        _ = await first.value
        if case .failure(.cancelled) = await queued.value {} else { Issue.record("Expected the write dropped") }
        #expect(await written.items == ["umsh:i: first"])
        if case .failure(.cancelled) = await drafts.save("late", for: key) {} else {
            Issue.record("Expected a save under the old owner refused")
        }
    }

    /// An open composer adds a kept reply as the core added it to the
    /// stored draft, so the composer's next save writes the same text.
    @Test func anOpenComposerAddsAKeptReplyAsTheCoreDoes() {
        let addition = DraftAddition(sequence: 1, address: "umsh:g", text: "ok")
        #expect(addition.added(to: "") == "ok")
        #expect(addition.added(to: "abc") == "abc\nok")
    }
}

private actor Written {
    private(set) var items: [String] = []
    func append(_ address: String, _ text: String) { items.append("\(address): \(text)") }
}

@Suite
struct BoundaryTests {
    @Test func aCommandsFailureSaysItsOwnCause() {
        let locked = MobileAppError.message(for: MobileAppError.Vault(error: .Unavailable))
        let unreadable = MobileAppError.message(for: MobileAppError.Vault(error: .Failed))
        let gone = MobileAppError.message(for: MobileAppError.NotFound)
        let full = MobileAppError.message(for: MobileAppError.GroupTableFull)
        let messages = [locked, unreadable, gone, full, MobileAppError.NoRadio.message]
        #expect(Set(messages).count == messages.count)
        #expect(!messages.contains { $0.isEmpty })
        // Anything that is not the core's own code still says something.
        #expect(!MobileAppError.message(for: CancellationError()).isEmpty)
        #expect(FailureNotice("Title", MobileAppError.NotFound).message == gone)
    }

    @Test func theProtocolsOwnGroupsFollowTheCoresRule() {
        func group(_ kind: StoredGroupKind, _ canonicalName: String?) -> GroupSummary {
            GroupSummary(
                id: UUID(), kind: kind, canonicalName: canonicalName, name: nil, alias: nil,
                groupHintHex: "0000", tint: Data([0, 0, 0]), regionCode: nil, maxFloodHops: nil,
                joinedPhone: true, notificationsEnabled: false, joinedAt: nil
            )
        }
        let publicGroup = group(.builtin, "public")
        let emergency = group(.builtin, "emergency")
        let byName = group(.public, "trail crew")
        let secret = group(.privateKey, nil)
        #expect(publicGroup.protocolMaxFloodHops != nil && !publicGroup.isEmergency)
        #expect(emergency.protocolMaxFloodHops != nil && emergency.isEmergency)
        #expect(byName.protocolMaxFloodHops == nil && !byName.isEmergency && byName.protocolRules.isEmpty)
        #expect(!publicGroup.protocolRules.isEmpty && !emergency.protocolRules.isEmpty)
        // Joining `public` by hand reaches the same group, with the same rules.
        #expect(group(.public, "public").protocolMaxFloodHops == publicGroup.protocolMaxFloodHops)
        // A public group can be joined again by its name; a private one
        // needs a new invitation.
        #expect(secret.leaveMessage != byName.leaveMessage)
        #expect(byName.leaveMessage == publicGroup.leaveMessage)
    }

    @Test func aRefusedConfigurationThrowsTheSessionsOwnCause() {
        let refused = RadioDriverAdapter.connectionError(.Refused(error: .UlcpUnexpectedFrame))
        #expect(refused as? MobileError == .UlcpUnexpectedFrame)
        #expect(RadioDriverAdapter.connectionError(.TimedOut)
            as? RadioConnectionError == .operationTimedOut)
    }

    @Test func transportProblemsKeepTheirCodes() {
        for problem in RadioTransportProblem.allCases {
            guard case let .transport(domain, code) = problem.problem else {
                Issue.record("Expected a transport problem")
                continue
            }
            #expect(domain == RadioTransportProblem.domain)
            #expect(RadioTransportProblem(rawValue: code) == problem)
            #expect(problem.problem.text == problem.text)
        }
    }

    @Test func anAdministeredLinkFailsWithTheErrorItsSetupStepNeeds() {
        func failure(_ problem: MobileRadioProblem?) -> RadioConnectionError {
            AdministrativeDeviceSession.connectionFailure(problem)
        }
        let unpaired = MobileRadioProblem.transport(
            domain: CBATTErrorDomain,
            code: Int64(CBATTError.insufficientEncryption.rawValue)
        )
        if case .pairingRequired = failure(unpaired) {} else {
            Issue.record("A missing pairing is a setup step")
        }
        if case .pairingRequired = failure(RadioTransportProblem.accessRemoved.problem) {} else {
            Issue.record("Access removed in Settings is a setup step")
        }
        if case .bluetoothUnavailable = failure(RadioTransportProblem.bluetoothOff.problem) {} else {
            Issue.record("Expected Bluetooth unavailable")
        }
        for gone in [nil, RadioTransportProblem.linkLost.problem,
                     RadioTransportProblem.connectionIncomplete.problem,
                     MobileRadioProblem.synchronizationStalled] {
            if case .radioNotFound = failure(gone) {} else {
                Issue.record("Expected radio not found for \(String(describing: gone))")
            }
        }
        for broken in [MobileRadioProblem.invalidFrame,
                       RadioTransportProblem.serviceMissing.problem] {
            if case .incompatibleProtocol = failure(broken) {} else {
                Issue.record("Expected an incompatible protocol for \(broken)")
            }
        }
    }

    @Test func chatFailuresHaveTheirOwnWords() {
        let generic = MobileAppError.message(for: TestFailure.unavailable)
        let kept = MobileAppError.MessageNotQueued(recorded: true).message
        let unrecorded = MobileAppError.MessageNotQueued(recorded: false).message
        let uncertified = MobileAppError.EmergencyNotCertified.message
        for words in [kept, unrecorded, uncertified] {
            #expect(!words.isEmpty)
            #expect(words != generic)
        }
        #expect(kept != unrecorded)
        #expect(uncertified.contains("EMERGENCY"))
    }

    @Test func reactionKindsAndGlyphsRoundTrip() {
        for entry in ReactionEmoji.palette {
            #expect(ReactionEmoji.glyph(for: entry.kind) == entry.glyph)
            #expect(ReactionEmoji.kind(for: entry.glyph) == entry.kind)
        }
        #expect(ReactionEmoji.glyph(for: .other(cluster: "👋🏽")) == "👋🏽")
        #expect(ReactionEmoji.kind(for: "👋🏽") == .other(cluster: "👋🏽"))
        #expect(ReactionEmoji.glyph(for: nil) == "")
    }

    @Test func onlyEmojiCanBePickedToReact() {
        for emoji: Character in ["🔥", "❤️", "👋🏽", "🇫🇷", "1️⃣", "👩‍💻", "🏴‍☠️", "‼️"] {
            #expect(emoji.isEmoji, "\(emoji)")
        }
        for text: Character in ["1", "a", "#", " ", "é", "\n"] {
            #expect(!text.isEmoji, "\(text)")
        }
    }

    @Test func recentReactionsAreTheNewestFivePicked() {
        var stored = ""
        for emoji in ["🔥", "👍", "❤️", "🎉", "🔥", "👀", "🙏", "🚀"] {
            stored = ReactionEmoji.recent(stored, picking: emoji)
        }
        let recent = ReactionEmoji.recent(from: stored)
        #expect(recent == ["🚀", "🙏", "👀", "🔥", "🎉"])
        #expect(ReactionEmoji.recentChoices(recent, mine: nil, filled: true) == recent)
        #expect(ReactionEmoji.recentChoices(recent, mine: "👍", filled: true) == recent)
        #expect(ReactionEmoji.recentChoices(recent, mine: "🎉", filled: true) == recent)
        #expect(ReactionEmoji.recentChoices(recent, mine: "🐟", filled: true) == ["🐟", "🚀", "🙏", "👀", "🔥"])

        // Until five are picked, suggestions make up the row, none twice.
        #expect(ReactionEmoji.recentChoices([], mine: nil, filled: true).count == 5)
        #expect(ReactionEmoji.recentChoices(["🔥", "🐟"], mine: nil, filled: true) == ["🔥", "🐟", "🎉", "🙏", "👀"])
        #expect(ReactionEmoji.recentChoices(["🔥"], mine: "🐟", filled: true) == ["🐟", "🔥", "🎉", "🙏", "👀"])
        #expect(ReactionEmoji.recentChoices(["🔥"], mine: nil, filled: false) == ["🔥"])
    }

    @Test func coreErrorsAreNotAllInvalidAddresses() {
        #expect(RustMeshEngine.inputError(.InvalidSecretKeyLength) == .coreFailure)
        #expect(RustMeshEngine.inputError(.InvalidIdentityData) == .invalidIdentityData)
        #expect(RustMeshEngine.inputError(.InvalidUri, invalidURI: .invalidGroupURI) == .invalidGroupURI)
        #expect(RustMeshEngine.inputError(.AddressOverflow) == .invalidAddress)
    }

    @Test func cancellationBeforeRegistrationResumesExactlyOnce() async {
        let waiter = RadioOperationWaiter<Int>()
        waiter.cancel()
        await #expect(throws: CancellationError.self) {
            try await withCheckedThrowingContinuation { continuation in
                #expect(!waiter.install(continuation))
                waiter.resume(returning: 42)
            } as Int
        }
    }
}

@Suite @MainActor
struct RuntimePersistenceTests {
    @Test func failedReloadRetainsLastSnapshotAndRetryRecovers() async throws {
        let fixture = try await StoreFixture()
        defer { fixture.remove() }
        let runtime = try radioLessRuntime(store: fixture.store)
        runtime.localIdentity = fixture.identity
        try fixture.store.coreStore.upsertPeer(
            ownerIdentityId: fixture.identity.id,
            publicAddress: fixture.identity.publicIdentity.canonicalAddress,
            peer: MobilePeerUpsertRecord(alias: "Peer", isSaved: true)
        )
        await runtime.reloadApplicationState()
        #expect(runtime.peers.count == 1)
        try fixture.execute("ALTER TABLE node_peer_repeater_entry RENAME TO test_hidden_reports;")
        await runtime.reloadApplicationState()
        #expect(runtime.peers.count == 1)
        #expect(runtime.stateLoadError != nil)
        try fixture.execute("ALTER TABLE test_hidden_reports RENAME TO node_peer_repeater_entry;")
        await runtime.reloadApplicationState()
        #expect(runtime.stateLoadError == nil)
        #expect(runtime.peers.count == 1)
    }
}

@Suite
struct MapNodeTests {
    private let now = Date(timeIntervalSince1970: 1_800_000_000)
    private let hint = Data([0xA1, 0xB2, 0xC3])

    private func peer(id: Int64) -> PeerSummary {
        PeerSummary(
            id: id,
            identity: MeshPublicIdentity(
                canonicalAddress: "node-\(id)",
                hint: MeshNodeHint(bytes: id == 1 ? hint : Data([0, 0, UInt8(id)]), text: "N\(id)")
            ),
            alias: nil, advertisedName: nil, systemRole: nil, storedRole: .repeater
        )
    }

    /// A pin as the core answers it, at 38.9, -120.1.
    private func record(
        kind: MobileMapPinKind,
        address: String?,
        reporter: String? = nil,
        heardAsOf: Date? = nil,
        attributable: Bool = true
    ) -> MobileMapNodeRecord {
        MobileMapNodeRecord(
            kind: kind, address: address, hint: hint, hintText: "A1B2C3",
            reporterAddress: reporter, relayedName: kind == .reported ? "Ridge" : nil,
            latitude: 38.9, longitude: -120.1, locationPrecision: 4, cellMeters: 611.5,
            reportedAtMs: Int64(now.timeIntervalSince1970 * 1_000),
            lastHeardAtMs: heardAsOf.map { Int64($0.timeIntervalSince1970 * 1_000) },
            heardAsOfMs: heardAsOf.map { Int64($0.timeIntervalSince1970 * 1_000) },
            capabilityBits: kind == .reported ? MeshNodeCapabilities.repeater.rawValue : 0,
            attributable: attributable
        )
    }

    @Test func recencyWindowsAdmitWhatWasHeardWithinThem() {
        let twoDaysAgo = now.addingTimeInterval(-2 * 86_400)
        #expect(MapRecencyFilter.day.admits(now.addingTimeInterval(-3_600), now: now))
        #expect(!MapRecencyFilter.day.admits(twoDaysAgo, now: now))
        #expect(MapRecencyFilter.week.admits(twoDaysAgo, now: now))
        #expect(MapRecencyFilter.any.admits(twoDaysAgo, now: now))
        // Never heard counts only when any age does.
        #expect(!MapRecencyFilter.week.admits(nil, now: now))
        #expect(MapRecencyFilter.any.admits(nil, now: now))
    }

    /// Showing one node on the map widens each filter only as far as it must.
    @Test func filtersWidenJustEnoughToShowANode() {
        let twoDaysAgo = now.addingTimeInterval(-2 * 86_400)
        #expect(MapRecencyFilter.hour.widened(toAdmit: twoDaysAgo, now: now) == .week)
        #expect(MapRecencyFilter.week.widened(toAdmit: now, now: now) == .week)
        #expect(MapRecencyFilter.day.widened(toAdmit: nil, now: now) == .any)

        let repeaters: MeshNodeCapabilities = [.repeater]
        #expect(MapCapabilityFilterOption.widened(repeaters, toAdmit: [.repeater, .mobile]) == repeaters)
        #expect(
            MapCapabilityFilterOption.widened(repeaters, toAdmit: [.textMessages, .mobile])
                == [.repeater, .mobile]
        )
        #expect(MapCapabilityFilterOption.widened(repeaters, toAdmit: []) == [])

        let saved = peer(id: 1)
        #expect(MapTierFilter.favorites.widened(toInclude: saved) == (saved.isSaved ? .saved : .all))
        #expect(MapTierFilter.saved.widened(toInclude: nil) == .all)
        #expect(MapTierFilter.all.widened(toInclude: nil) == .all)
    }

    /// The pin says whether its claims may be attributed to the node by the
    /// core's flag, not by the advertisement's signature read here.
    @Test func aPinIsAttributableOnlyWhenTheCoreSaysSo() {
        let placed = peer(id: 3)
        for attributable in [false, true] {
            let nodes = MapNode.nodes(
                [record(kind: .own, address: placed.identity.canonicalAddress, attributable: attributable)],
                peers: [placed]
            )
            #expect(nodes.map(\.isAttributable) == [attributable])
        }
    }

    /// Pins join the peers read in the same answer: an own pin is its row, a
    /// reported one hangs from its repeater and names a node only when the
    /// core matched one.
    @Test func pinsJoinThePeersReadWithThem() {
        let repeater = peer(id: 2)
        let known = peer(id: 1)
        let nodes = MapNode.nodes(
            [
                record(kind: .own, address: known.identity.canonicalAddress),
                record(kind: .reported, address: nil, reporter: repeater.identity.canonicalAddress),
                record(kind: .reported, address: nil, reporter: "not-read"),
            ],
            peers: [known, repeater]
        )
        #expect(nodes.map(\.id) == [.peer(1), .neighbor(hint: hint)])
        #expect(nodes[0].peer?.id == 1)
        #expect(nodes[1].peer == nil)
        #expect(nodes[1].reportedBy?.id == 2)
        #expect(nodes[1].displayName == "Ridge")
        #expect(nodes[1].capabilities == .repeater)
    }

    @Test func aReportAgesByWhenTheRepeaterLastHeardTheNode() throws {
        let repeater = peer(id: 2)
        func reported(heardAsOf: Date?) throws -> MapNode {
            try #require(MapNode.nodes(
                [record(kind: .reported, address: nil, reporter: repeater.identity.canonicalAddress, heardAsOf: heardAsOf)],
                peers: [repeater]
            ).first)
        }
        // Two days before the repeater answered.
        let quiet = try reported(heardAsOf: now.addingTimeInterval(-2 * 86_400))
        #expect(!quiet.passes(tier: .all, capabilities: [], recency: .day, now: now))
        #expect(quiet.passes(tier: .all, capabilities: [], recency: .week, now: now))
        // Never placed on the air: older than any window.
        let longAgo = try reported(heardAsOf: nil)
        #expect(!longAgo.passes(tier: .all, capabilities: [], recency: .week, now: now))
        #expect(longAgo.passes(tier: .all, capabilities: [], recency: .any, now: now))
    }
}

/// A runtime over a core that is never started and never given a radio,
/// reading `store`.
@MainActor
func radioLessRuntime(store: SQLiteApplicationStore) throws -> AppRuntime {
    AppRuntime(
        radioConnection: NoRadioConnection(),
        opened: .success(try AppCoreHost.radioLess(over: store))
    )
}

private struct StoreFixture {
    let url: URL
    let store: SQLiteApplicationStore
    let identity: LocalIdentitySnapshot
    init() async throws {
        url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString + ".sqlite")
        store = try SQLiteApplicationStore(path: url.path)
        let publicIdentity = try await RustMeshEngine().unlockIdentity(secretKey: Data(repeating: 7, count: 32))
        identity = .init(id: publicIdentity.canonicalAddress, publicIdentity: publicIdentity)
        try await store.insertIdentity(id: identity.id, publicAddress: publicIdentity.canonicalAddress)
    }
    func execute(_ sql: String) throws {
        var db: OpaquePointer?
        guard sqlite3_open(url.path, &db) == SQLITE_OK else { throw TestFailure.unavailable }
        defer { sqlite3_close(db) }
        guard sqlite3_exec(db, sql, nil, nil, nil) == SQLITE_OK else { throw TestFailure.unavailable }
    }
    func remove() { try? FileManager.default.removeItem(at: url) }
}

@Suite
struct PeerAvatarTests {
    private func textIsWhite(_ bytes: [UInt8]) -> Bool {
        AvatarStyle.peer(hint: MeshNodeHint(bytes: Data(bytes), text: "test")).text == .white
    }

    /// The vectors in docs/ux/src/apps/peer-identity-and-sessions.md.
    @Test func guidelineVectorsChooseTheDocumentedTextColor() {
        #expect(!textIsWhite([0xA1, 0xB2, 0x03]))
        #expect(textIsWhite([0x84, 0x81, 0x1B]))
        #expect(textIsWhite([0x5E, 0xA1, 0xB2]))
        #expect(textIsWhite([0x8B, 0x60, 0xF5]))
    }

    @Test func textColorFollowsPerceivedContrast() {
        #expect(!textIsWhite([0xFF, 0xFF, 0xFF]))
        #expect(!textIsWhite([0x80, 0xFF, 0x00]))
        #expect(!textIsWhite([0xFF, 0xFF, 0x00]))
        #expect(textIsWhite([0x00, 0x00, 0xFF]))
        #expect(textIsWhite([0xFF, 0x00, 0x00]))
        #expect(textIsWhite([0x00, 0x00, 0x00]))
    }

    @Test func shapeRulesApplyInOrder() {
        #expect(PeerAvatarShape(role: .repeater, capabilities: .textMessages) == .circle)
        #expect(PeerAvatarShape(role: .chat, capabilities: []) == .circle)
        #expect(PeerAvatarShape(role: .bridge, capabilities: []) == .triangle)
        #expect(PeerAvatarShape(role: .repeater, capabilities: nil) == .triangle)
        #expect(PeerAvatarShape(role: .tracker, capabilities: .repeater) == .hexagon)
        #expect(PeerAvatarShape(role: .unknown, capabilities: nil) == .hexagon)
    }

    @Test func storedChatRoleWithoutAdvertisementIsACircle() {
        let identity = MeshPublicIdentity(
            canonicalAddress: "test",
            hint: MeshNodeHint(bytes: Data([1, 2, 3]), text: "Test")
        )
        let chat = PeerSummary(
            id: 1, identity: identity, alias: nil, advertisedName: nil, systemRole: nil, storedRole: .chat
        )
        let unknown = PeerSummary(
            id: 2, identity: identity, alias: nil, advertisedName: nil, systemRole: nil, storedRole: .unknown
        )
        #expect(chat.avatarShape == .circle)
        #expect(chat.roleLabel == "Chat")
        #expect(unknown.avatarShape == .hexagon)
        #expect(unknown.roleLabel == nil)
    }

    /// The goldens Android's `AvatarStyleTest` reads too, so both apps draw a
    /// node and a group the same.
    @Test func sharedGoldensMatch() throws {
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("docs/ux/src/apps/avatar-goldens.tsv")
        let rows = try String(contentsOf: url, encoding: .utf8)
            .split(separator: "\n")
            .filter { !$0.hasPrefix("#") && !$0.hasPrefix("kind\t") }
            .map { $0.split(separator: "\t", omittingEmptySubsequences: false).map(String.init) }
        #expect(rows.count > 60)

        func bytes(_ hex: String) -> Data {
            var data = Data()
            var rest = Substring(hex)
            while !rest.isEmpty {
                data.append(UInt8(rest.prefix(2), radix: 16)!)
                rest = rest.dropFirst(2)
            }
            return data
        }
        func octets(_ color: UIColor) -> [Int] {
            var red: CGFloat = 0, green: CGFloat = 0, blue: CGFloat = 0
            color.getRed(&red, green: &green, blue: &blue, alpha: nil)
            return [red, green, blue].map { Int(($0 * 255).rounded()) }
        }

        for row in rows {
            let want = Array(bytes(row[4]))
            switch row[0] {
            case "peer":
                let style = AvatarStyle.peer(hint: MeshNodeHint(bytes: bytes(row[1]), text: row[7]))
                #expect(octets(style.fill) == want.map(Int.init), "fill \(row[1])")
                #expect((style.text == .white) == (row[5] == "white"), "text \(row[1])")
                let capabilities = row[3] == "-" ? nil : MeshNodeCapabilities(rawValue: UInt8(row[3], radix: 16)!)
                let shape = PeerAvatarShape(role: PeerRole(roleCode: UInt8(row[2])!), capabilities: capabilities)
                #expect("\(shape)" == row[6], "shape \(row[1])")
                #expect(style.lines == [String(row[7].prefix(2)), String(row[7].dropFirst(2))])
            case "group":
                let style = AvatarStyle.group(canonicalName: nil, title: "X", groupHintHex: "00", tint: bytes(row[1]))
                let got = octets(style.fill)
                // UIKit keeps components as floats; the golden rounds them.
                #expect(zip(got, want).allSatisfy { abs($0 - Int($1)) <= 1 }, "fill \(row[1]): \(got)")
                #expect((style.text == .white) == (row[5] == "white"), "text \(row[1])")
            default:
                Issue.record("unknown row kind \(row[0])")
            }
        }
    }
}

@Suite
struct RepeatCaptionTests {
    @Test func namesTheLeadRepeaterAndCountsTheRest() {
        #expect(RepeatCaption.text(lead: nil, count: 0) == "Sent")
        #expect(RepeatCaption.text(lead: "Tallac Ridge", count: 1) == "Sent via Tallac Ridge")
        #expect(RepeatCaption.text(lead: "Tallac Ridge", count: 2) == "Sent via Tallac Ridge and 1 other")
        #expect(RepeatCaption.text(lead: "Tallac Ridge", count: 3) == "Sent via Tallac Ridge and 2 others")
    }

    @Test func countsRepeatersThatNamedNobody() {
        #expect(RepeatCaption.text(lead: nil, count: 1) == "Heard a repeat")
        #expect(RepeatCaption.text(lead: nil, count: 3) == "Heard 3 repeats")
    }
}

@Suite
struct RadioBatteryTests {
    @Test func theSymbolIsTheNearestQuarter() {
        #expect(RadioToolbarItem.batterySymbol(for: 0) == "battery.0percent")
        #expect(RadioToolbarItem.batterySymbol(for: 12) == "battery.0percent")
        #expect(RadioToolbarItem.batterySymbol(for: 13) == "battery.25percent")
        #expect(RadioToolbarItem.batterySymbol(for: 55) == "battery.50percent")
        #expect(RadioToolbarItem.batterySymbol(for: 63) == "battery.75percent")
        #expect(RadioToolbarItem.batterySymbol(for: 87) == "battery.75percent")
        #expect(RadioToolbarItem.batterySymbol(for: 88) == "battery.100percent")
    }

    private func record(cached: Bool, phase: MobileRadioPhase) -> MobileRadioStateRecord {
        MobileRadioStateRecord(
            phase: phase, name: "T1000-E", linkId: UUID().uuidString, host: .ours, deviceKey: nil,
            battery: UlcpBatteryRecord(percentage: 78, voltageMv: 3_900, chargeState: .charging),
            batteryReadAtMs: 1_800_000_000_000, batteryCached: cached, alert: nil, clock: nil,
            position: nil, provisioning: nil, problem: nil
        )
    }

    @Test func aReadingFromAnEarlierLinkIsShownWithItsAge() {
        let snapshot = RadioSnapshot(record(cached: true, phase: .reconnecting))
        #expect(snapshot.batteryCached)
        #expect(snapshot.batteryPercentage == 78)
        // A past reading's charge state says nothing about now.
        #expect(snapshot.chargeState == nil)
        let readAt = Date(unixMilliseconds: 1_800_000_000_000)
        let summary = snapshot.accessibleSummary(now: readAt.addingTimeInterval(12 * 60))
        #expect(summary.contains(AgePresentation.text(since: readAt, now: readAt.addingTimeInterval(12 * 60))))
    }

    @Test func aLiveReadingHasNoAge() {
        let snapshot = RadioSnapshot(record(cached: false, phase: .attached))
        #expect(!snapshot.batteryCached)
        #expect(snapshot.chargeState == .charging)
        let readAt = Date(unixMilliseconds: 1_800_000_000_000)
        let later = readAt.addingTimeInterval(12 * 60)
        #expect(!snapshot.accessibleSummary(now: later).contains(AgePresentation.text(since: readAt, now: later)))
    }

    @Test func theSettingsStatusLineCarriesOnlyALiveLevel() {
        let level = (0.78).formatted(.percent)
        let live = RadioSnapshot(record(cached: false, phase: .attached))
        #expect(live.statusLine.contains(level))
        #expect(live.statusLine.contains(live.linkState.statusLabel))
        let cached = RadioSnapshot(record(cached: true, phase: .reconnecting))
        #expect(cached.statusLine == cached.linkState.statusLabel)
    }

    @Test func anAdministeredDeviceShowsOnlyItsLiveReading() {
        #expect(AdministeredDeviceSnapshot(record(cached: true, phase: .reconnecting)).batteryPercentage == nil)
        #expect(AdministeredDeviceSnapshot(record(cached: false, phase: .attached)).batteryPercentage == 78)
    }
}

@Suite
struct TranscriptActionExpiryTests {
    private static func message(
        _ row: Int64,
        reviseUntil: Int64? = nil,
        actions: MessageActions = MessageActions()
    ) -> ChatMessageSummary {
        ChatMessageSummary(
            id: "s:\(row)", body: "m\(row)", isOutbound: true, deliveryState: nil,
            isDeleted: false, isEdited: false, sessionID: "s", handle: UInt32(row),
            wireID: nil, epoch: nil,
            cursor: ChatMessageCursor(createdAtMilliseconds: row, rowID: row),
            createdAtMilliseconds: row,
            reviseUntilMilliseconds: reviseUntil,
            actions: actions
        )
    }

    @Test func theWindowIsReadAgainWhenTheFirstOfferLapses() {
        var window = TranscriptWindow()
        window.replace(with: TranscriptPage(messages: [
            // Past its window: it offers nothing timed, so it sets nothing.
            Self.message(1, reviseUntil: 500, actions: MessageActions(delete: true)),
            Self.message(2, reviseUntil: 3_000, actions: MessageActions(edit: true, delete: true)),
            Self.message(3, reviseUntil: 2_000, actions: MessageActions(resend: .inPlace)),
            // Going as new does not lapse.
            Self.message(4, reviseUntil: 1_000, actions: MessageActions(resend: .asNew)),
        ]), revision: 1)
        #expect(window.nextActionExpiry == Date(storeMilliseconds: 2_000))

        window.replace(with: TranscriptPage(messages: [
            Self.message(1, reviseUntil: 500, actions: MessageActions(delete: true)),
        ]), revision: 2)
        #expect(window.nextActionExpiry == nil)

        window.replace(with: TranscriptPage(messages: [
            Self.message(1, reviseUntil: 1_500, actions: MessageActions(requestParts: true)),
        ]), revision: 3)
        #expect(window.nextActionExpiry == Date(storeMilliseconds: 1_500))
    }

    @MainActor
    @Test func anOpenTranscriptIsReadThroughTheNewestMessageAtTheLiveEdge() {
        let scroll = TranscriptScrollState()
        var window = TranscriptWindow()
        // Nothing loaded: nothing has been seen.
        #expect(scroll.takeReadThrough(in: window, unreadCount: 1) == nil)

        window.replace(with: TranscriptPage(messages: [Self.message(1)]), revision: 1)
        let first = window.newestCursor?.createdAtMilliseconds
        #expect(scroll.takeReadThrough(in: window, unreadCount: 0) == nil)
        #expect(scroll.takeReadThrough(in: window, unreadCount: 1) == first)
        // Once for each arrival, however often it is asked.
        #expect(scroll.takeReadThrough(in: window, unreadCount: 1) == nil)

        // Arriving while the reader is up in the history waits for them.
        window.replace(with: TranscriptPage(messages: [Self.message(1), Self.message(2)]), revision: 2)
        scroll.followsLatestMessage = false
        #expect(scroll.takeReadThrough(in: window, unreadCount: 1) == nil)
        scroll.followsLatestMessage = true
        window.hasNewer = true
        #expect(scroll.takeReadThrough(in: window, unreadCount: 1) == nil)
        window.hasNewer = false
        let second = window.newestCursor?.createdAtMilliseconds
        #expect(second != first)
        #expect(scroll.takeReadThrough(in: window, unreadCount: 1) == second)
    }
}

/// The Join sheet's alias field (DP3-112): what is filled in for a held
/// group stays with that group, and emptying it clears that group's
/// alias and no other.
@Suite
struct GroupAliasDraftTests {
    private func held(_ alias: String?) -> GroupSummary {
        GroupSummary(
            id: UUID(), kind: .public, canonicalName: "trail crew", name: "trail crew", alias: alias,
            groupHintHex: "0000", tint: Data([0, 0, 0]), regionCode: nil, maxFloodHops: nil,
            joinedPhone: true, notificationsEnabled: true, joinedAt: nil
        )
    }

    @Test func aHeldGroupsAliasIsFilledInAndKeptAsIs() {
        let hikers = held("Hikers")
        var draft = GroupAliasDraft()
        draft.previewed(hikers)
        #expect(draft.text == "Hikers")
        let outcome = draft.outcome(for: hikers)
        #expect(outcome.alias == "Hikers" && !outcome.clears)
    }

    @Test func emptyingTheFilledInAliasClearsItsGroup() {
        let hikers = held("Hikers")
        var draft = GroupAliasDraft()
        draft.previewed(hikers)
        draft.type("  ")
        let outcome = draft.outcome(for: hikers)
        #expect(outcome.alias == nil && outcome.clears)
        // Looking the same group up again keeps the emptied field.
        draft.previewed(hikers)
        #expect(draft.outcome(for: hikers).clears)
    }

    @Test func aFilledInAliasNeverReachesAnotherGroup() {
        let hikers = held("Hikers")
        let bikers = held(nil)
        var draft = GroupAliasDraft()
        draft.previewed(hikers)
        draft.previewed(bikers)
        #expect(draft.text.isEmpty)
        let outcome = draft.outcome(for: bikers)
        #expect(outcome.alias == nil && !outcome.clears)
        // A group the phone does not hold starts unnamed too.
        draft.previewed(hikers)
        draft.previewed(nil)
        #expect(draft.text.isEmpty && draft.outcome(for: nil) == (nil, false))
    }

    @Test func anEmptiedFieldShowsTheNextGroupsOwnAlias() {
        let hikers = held("Hikers")
        let bikers = held("Bikers")
        var draft = GroupAliasDraft()
        draft.previewed(hikers)
        draft.type("")
        draft.previewed(bikers)
        #expect(draft.text == "Bikers" && !draft.outcome(for: bikers).clears)
    }

    @Test func aTypedAliasStaysAcrossLookups() {
        let bikers = held("Bikers")
        var draft = GroupAliasDraft()
        draft.type("Crew")
        draft.previewed(held("Hikers"))
        draft.previewed(bikers)
        let outcome = draft.outcome(for: bikers)
        #expect(outcome.alias == "Crew" && !outcome.clears)
    }

    @Test func aNewGroupWithAnEmptyFieldJoinsUnnamed() {
        let draft = GroupAliasDraft()
        #expect(draft.outcome(for: nil) == (nil, false))
    }
}

/// What an open request redraws on: a gap that stops waiting, or a change
/// to an older message, moves nothing else the list of requests reads.
@Suite @MainActor
struct MessageRequestRevisionTests {
    @Test func aChangedMessageMovesTheRequestsRevision() async throws {
        let fixture = try await StoreFixture()
        defer { fixture.remove() }
        let vault = MemorySecretVault()
        try await seedStaging(
            store: fixture.store.coreStore,
            vault: vault,
            ownerIdentityId: fixture.identity.id,
            nowMs: Date.now.storeMilliseconds
        )
        let runtime = AppRuntime(
            radioConnection: NoRadioConnection(),
            opened: .success(try AppCoreHost.radioLess(over: fixture.store, vault: vault))
        )
        runtime.localIdentity = fixture.identity
        await runtime.reloadApplicationState()
        let before = try #require(runtime.messageRequests.first)

        runtime.coordinator.bumpChatRevisions([before.record.conversationAddress])
        await runtime.reloadConversationState()
        let after = try #require(runtime.messageRequests.first)
        #expect(after.record == before.record)
        #expect(after.messageRevision == before.messageRevision + 1)
    }
}

/// Join through the runtime to a started, radio-less core: emptying a held
/// group's filled-in alias and joining again clears it in the store.
@Suite @MainActor
struct GroupJoinAliasRuntimeTests {
    @Test func emptyingAHeldGroupsAliasClearsIt() async throws {
        let fixture = try await StoreFixture()
        defer { fixture.remove() }
        let runtime = AppRuntime(
            radioConnection: NoRadioConnection(),
            opened: .success(try AppCoreHost.radioLess(over: fixture.store, vault: MemorySecretVault()))
        )
        runtime.localIdentity = fixture.identity
        let core = try #require(runtime.core)
        try await core.start(identity: MobileIdentity.unlock(secretKey: Data(repeating: 7, count: 32)))
        do {
            let join = try #require(runtime.groupActions(enterConversation: { _ in }).join)
            var typed = GroupAliasDraft()
            typed.type("Hikers")
            _ = try await typed.join("Ridge", existing: nil, openConversation: false, through: join)
            let held = try #require(runtime.groups.first { $0.kind != .builtin })
            #expect(held.alias == "Hikers")

            // Joining again with the filled-in alias untouched keeps it.
            var kept = GroupAliasDraft()
            kept.previewed(held)
            _ = try await kept.join("Ridge", existing: held, openConversation: false, through: join)
            #expect(runtime.groups.first { $0.id == held.id }?.alias == "Hikers")

            var emptied = GroupAliasDraft()
            emptied.previewed(held)
            emptied.type("")
            _ = try await emptied.join("Ridge", existing: held, openConversation: false, through: join)
            let cleared = try #require(runtime.groups.first { $0.id == held.id })
            #expect(cleared.alias == nil && cleared.joinedPhone)
        } catch {
            await core.stop()
            throw error
        }
        await core.stop()
    }
}
