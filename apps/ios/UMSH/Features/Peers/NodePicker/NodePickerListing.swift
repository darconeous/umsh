import Foundation
import UMSHMobileCore

/// Which nodes a picker lists, by what they say they are.
enum NodePickerFilter: String, CaseIterable, Identifiable, Sendable {
    case all
    case people
    case repeaters
    case sensors

    var id: Self { self }

    var label: LocalizedStringResource {
        switch self {
        case .all: LocalizedStringResource("All", comment: "Node picker filter: every node.")
        case .people: LocalizedStringResource("People", comment: "Node picker filter: nodes that exchange text messages.")
        case .repeaters: LocalizedStringResource("Repeaters", comment: "Node picker filter: nodes that forward traffic, bridges included.")
        case .sensors: LocalizedStringResource("Sensors", comment: "Node picker filter: sensors and trackers.")
        }
    }

    func admits(_ peer: PeerSummary) -> Bool {
        switch self {
        case .all: true
        // A person saved by address may never have said what they are. This
        // phone's own radio may not have either, and is nobody.
        case .people:
            peer.offersTextMessages || (peer.role == .unknown && peer.isSaved && !peer.isUlcpDevice)
        case .repeaters: peer.isLikelyRepeater
        case .sensors: peer.role == .sensor || peer.role == .tracker
        }
    }
}

enum NodePickerSort: String, CaseIterable, Identifiable, Sendable {
    case alphabetical
    case recentlyHeard

    var id: Self { self }

    var label: LocalizedStringResource {
        switch self {
        case .alphabetical: LocalizedStringResource("Alphabetical", comment: "Sort order: by name.")
        case .recentlyHeard: LocalizedStringResource("Recently heard", comment: "Sort order: the node heard last comes first.")
        }
    }

    func arrange(_ peers: [PeerSummary]) -> [PeerSummary] {
        switch self {
        case .alphabetical:
            peers.sorted(by: PeerSummary.precedesByName)
        case .recentlyHeard:
            peers.sorted {
                let (first, second) = ($0.lastHeard ?? .distantPast, $1.lastHeard ?? .distantPast)
                return first == second ? PeerSummary.precedesByName($0, $1) : first > second
            }
        }
    }
}

/// What a node picker shows for one query, filter, and sort order.
///
/// With no query, the saved nodes. A query reaches every recorded node. One
/// that is a whole address, key, or link names one node, shown whatever the
/// filter says and whether or not this phone has ever heard of it.
struct NodePickerListing: Equatable, Sendable {
    struct Request: Equatable, Sendable {
        var peers: [PeerSummary]
        /// Addresses never listed.
        var excluded: Set<String> = []
        var query = ""
        var filter = NodePickerFilter.all
        var sort = NodePickerSort.alphabetical

        var isSearching: Bool {
            !query.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        }
    }

    /// Saved favorites; empty while searching, when they are among `saved`.
    private(set) var favorites: [PeerSummary] = []
    private(set) var saved: [PeerSummary] = []
    /// Recorded but not saved; only a search shows them.
    private(set) var discovered: [PeerSummary] = []
    /// The node the query names, when this phone has no record of it.
    private(set) var unrecorded: PeerSummary?
    /// Nothing is listed, and lifting the filter would change that.
    private(set) var isHiddenByFilter = false

    var isEmpty: Bool {
        favorites.isEmpty && saved.isEmpty && discovered.isEmpty && unrecorded == nil
    }

    init() {}

    init(_ request: Request) {
        let peers = request.peers.filter { !request.excluded.contains($0.identity.canonicalAddress) }
        if request.isSearching, let named = PeerSummary(naming: request.query) {
            let address = named.identity.canonicalAddress
            guard !request.excluded.contains(address) else { return }
            if let peer = peers.first(where: { $0.identity.canonicalAddress == address }) {
                if peer.isListedUnsearched { saved = [peer] } else { discovered = [peer] }
            } else {
                unrecorded = named
            }
            return
        }

        let reachable = peers.filter {
            request.isSearching ? $0.matches(searchQuery: request.query) : $0.isListedUnsearched
        }
        let listed = request.sort.arrange(reachable.filter(request.filter.admits))
        if request.isSearching {
            saved = listed.filter(\.isListedUnsearched)
            discovered = listed.filter { !$0.isListedUnsearched }
        } else {
            favorites = listed.filter(\.isFavorite)
            saved = listed.filter { !$0.isFavorite }
        }
        isHiddenByFilter = listed.isEmpty && !reachable.isEmpty
    }
}

private extension PeerSummary {
    /// Saved, or this phone's own radio: what the Peers tab lists before
    /// anything is searched for.
    var isListedUnsearched: Bool { isSaved || isUlcpDevice }

    /// The node a whole address, key, or `umsh:` link names, as one this
    /// phone has no record of. `nil` for any other text.
    init?(naming text: String) {
        guard let record = try? inspectPeerIdentity(input: text) else { return nil }
        // A link's claims are the node's own only if its signature holds.
        let advertised = record.identity
            .map(RustMeshEngine.identity(from:))
            .flatMap { $0.signature == .invalid ? nil : $0 }
        self = .unrecorded(
            MeshPublicIdentity(
                canonicalAddress: record.canonicalAddress,
                hint: MeshNodeHint(bytes: record.hint.bytes, text: record.hint.text)
            ),
            advertisedIdentity: advertised
        )
    }
}
