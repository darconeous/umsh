import Foundation
import Testing
import UMSHMobileCore
@testable import UMSH

// The rules behind the node picker and the Peer Nodes screen: what each
// query, filter and sort order lists, and how a device's keys become rows.

/// A node whose key is `byte` repeated.
private func node(
    _ byte: UInt8,
    name: String? = nil,
    role: PeerRole = .chat,
    heard: TimeInterval? = nil,
    saved: Bool = true,
    favorite: Bool = false,
    repeats: Bool = false,
    system: MobileStoredSystemRole? = nil
) -> PeerSummary {
    PeerSummary(
        id: Int64(byte),
        identity: MeshPublicIdentity(publicKey: Data(repeating: byte, count: 32))!,
        alias: name,
        advertisedName: nil,
        systemRole: system,
        storedRole: role,
        lastHeard: heard.map { Date(timeIntervalSince1970: $0) },
        isSaved: saved,
        isFavorite: favorite,
        isLikelyRepeater: repeats
    )
}

private func ids(_ peers: [PeerSummary]) -> [Int64] { peers.map(\.id) }

@Suite
struct NodePickerListingTests {
    private let peers = [
        node(1, name: "Pat", heard: 10, favorite: true),
        node(2, name: "carson pass", role: .repeater, heard: 30, repeats: true),
        node(3, name: "Alex", heard: 20),
        node(4, name: "Echo Lakes", saved: false),
        node(5, saved: false),
    ]

    private func listing(
        _ query: String = "",
        filter: NodePickerFilter = .all,
        sort: NodePickerSort = .alphabetical,
        excluded: Set<String> = []
    ) -> NodePickerListing {
        NodePickerListing(.init(peers: peers, excluded: excluded, query: query, filter: filter, sort: sort))
    }

    @Test func withoutAQueryOnlySavedNodesAreListedByName() {
        let shown = listing()
        #expect(ids(shown.favorites) == [1])
        #expect(ids(shown.saved) == [3, 2])
        #expect(shown.discovered.isEmpty)
    }

    @Test func recentlyHeardPutsTheLatestFirst() {
        #expect(ids(listing(sort: .recentlyHeard).saved) == [2, 3])
        let never = NodePickerSort.recentlyHeard.arrange([node(7, name: "B"), node(8, name: "A"), node(9, name: "C", heard: 1)])
        #expect(ids(never) == [9, 8, 7])
    }

    @Test func aQueryReachesNodesThatAreNotSaved() {
        let shown = listing("e")
        #expect(shown.favorites.isEmpty)
        #expect(ids(shown.saved).contains(3))
        #expect(ids(shown.discovered).contains(4))
        #expect(listing("   ") == listing())
    }

    @Test func filtersGoByWhatANodeSaysItIs() {
        #expect(ids(listing(filter: .repeaters).saved) == [2])
        #expect(ids(listing(filter: .people).favorites + listing(filter: .people).saved) == [1, 3])
        // Saved by address, and never heard to say.
        #expect(NodePickerFilter.people.admits(node(6, role: .unknown)))
        #expect(!NodePickerFilter.people.admits(node(6, role: .unknown, saved: false)))
        // The phone's own radio may never have said either.
        #expect(!NodePickerFilter.people.admits(node(6, role: .unknown, system: .companionRadio)))
        #expect(NodePickerFilter.sensors.admits(node(6, role: .tracker)))
        #expect(!NodePickerFilter.sensors.admits(node(6)))
    }

    @Test func anEmptyListSaysWhetherTheFilterEmptiedIt() {
        #expect(listing(filter: .sensors).isEmpty)
        #expect(listing(filter: .sensors).isHiddenByFilter)
        #expect(listing("carson", filter: .people).isHiddenByFilter)
        #expect(listing("zzz", filter: .people).isEmpty)
        #expect(!listing("zzz", filter: .people).isHiddenByFilter)
    }

    @Test func aWholeAddressNamesOneNodeWhateverTheFilter() {
        let repeater = peers[1].identity
        for text in [repeater.canonicalAddress, " \(repeater.nodeURI)\n"] {
            let shown = listing(text, filter: .people)
            #expect(ids(shown.saved) == [2])
            #expect(shown.unrecorded == nil)
        }
        #expect(ids(listing(peers[3].identity.canonicalAddress).discovered) == [4])
    }

    @Test func anAddressNobodyHasHeardOfIsANewNode() {
        let stranger = node(9).identity
        let shown = listing(stranger.canonicalAddress, filter: .people)
        #expect(shown.saved.isEmpty && shown.discovered.isEmpty)
        #expect(shown.unrecorded?.identity == stranger)
        #expect(shown.unrecorded?.isSaved == false)
        #expect(shown.unrecorded?.isUnknown == true)
        // Not yet a whole address.
        #expect(listing(String(stranger.canonicalAddress.dropLast())).unrecorded == nil)
    }

    @Test func excludedNodesAreNeverOffered() {
        #expect(ids(listing(excluded: [peers[2].identity.canonicalAddress]).saved) == [2])
        let stranger = node(9).identity
        for identity in [peers[2].identity, stranger] {
            #expect(listing(identity.canonicalAddress, excluded: [identity.canonicalAddress]).isEmpty)
        }
    }
}

@Suite
struct RemotePeerNodesListingTests {
    private func entry(_ byte: UInt8, isThisPhone: Bool = false, removable: Bool = true) -> MobileKeyEntryRecord {
        MobileKeyEntryRecord(key: Data(repeating: byte, count: 32), isThisPhone: isThisPhone, removable: removable)
    }

    @Test func nodesAreByNameWithStrangersLastAndThisPhoneApart() {
        let listing = RemotePeerNodesListing(
            entries: [
                MobileKeyEntryRecord(key: Data([1, 2]), isThisPhone: false, removable: true),
                entry(9), entry(1), entry(5, isThisPhone: true), entry(2), entry(3, removable: false),
            ],
            knownPeers: [
                node(1, name: "Pat"),
                node(2, name: "Echo Lakes", saved: false),
                node(3, name: "alex"),
            ]
        )
        #expect(listing.rows.map(\.peer?.listName) == ["alex", "Echo Lakes", "Pat", node(9, saved: false).listName, nil])
        #expect(listing.rows.map(\.removable) == [false, true, true, true, true])
        #expect(listing.rows.map(\.peer?.isSaved) == [true, false, true, false, nil])
        #expect(listing.rows[3].id == Data(repeating: 9, count: 32))
    }

    @Test func aNamelessNodeStillSaysWhatIsKnownOfIt() {
        let listing = RemotePeerNodesListing(
            entries: [entry(1), entry(2), entry(3), entry(9)],
            knownPeers: [
                node(1, name: "Pat"),
                node(2, name: "Quinn", saved: false),
                node(3, role: .repeater, saved: false),
            ]
        )
        let role = node(3, role: .repeater, saved: false).roleAndLastHeard
        #expect(role != nil)
        #expect(listing.rows.first { $0.peer?.id == 3 }?.subtitle == role)
        #expect(listing.rows.first { $0.peer?.id == 1 }?.subtitle == node(1).roleAndLastHeard)
        // Named but not saved: the second line says so.
        #expect(listing.rows.first { $0.peer?.id == 2 }?.subtitle != node(2, saved: false).roleAndLastHeard)
        // Never heard of at all.
        #expect(listing.rows.first { $0.id == Data(repeating: 9, count: 32) }?.subtitle == nil)
    }

    @Test func onlyANamelessUnsavedNodeIsUnknown() {
        #expect(node(1, saved: false).isUnknown)
        #expect(!node(1).isUnknown)
        #expect(!node(1, name: "Pat", saved: false).isUnknown)
        #expect(node(1).listName == node(1).identity.hint.text)
    }

    @Test func aKeyAndItsAddressNameTheSameNode() {
        let key = Data(repeating: 0x42, count: 32)
        #expect(MeshPublicIdentity(publicKey: key)?.publicKey == key)
        #expect(MeshPublicIdentity(publicKey: Data([1, 2, 3])) == nil)
    }
}
