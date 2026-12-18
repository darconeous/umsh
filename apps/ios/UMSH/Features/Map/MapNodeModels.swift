import CoreLocation
import Foundation
import UMSHMobileCore

/// What a pin on the map stands for.
///
/// A node's own claim is keyed by its row; a position a repeater reported for
/// one of its neighbors is keyed by the hint the repeater gave, since that may
/// be all anyone knows about it.
enum MapNodeID: Hashable {
    case peer(Int64)
    case neighbor(hint: Data)
}

/// One node's reported location, ready to draw.
///
/// A flat value rather than a reference into the peer list, so the derivation
/// can be compared cheaply: the app root reloads on every advertisement, and
/// an unchanged mesh has to produce an equal array or the map redraws for
/// nothing.
struct MapNode: Identifiable, Hashable {
    let id: MapNodeID
    /// The node this pin is, when this phone knows it: the node whose own
    /// identity placed it, or a known node a repeater placed. `nil` for a
    /// neighbor known only by a hint, which has no page to open.
    let peer: PeerSummary?
    let displayName: String
    let hint: MeshNodeHint
    let isFavorite: Bool
    /// The repeater whose neighbor listing placed this pin. `nil` when the
    /// node placed itself.
    let reportedBy: PeerSummary?
    /// The name the repeater relayed for the node. `nil` for a node's own
    /// pin.
    var relayedName: String? = nil
    let latitude: Double
    let longitude: Double
    /// How wide the reported grid cell is. A location names a cell, not a
    /// point; without this the marker would claim a precision the node never
    /// reported.
    let cellMeters: Double?
    /// When the claim was made: the identity bundle's own timestamp for a
    /// node's own position, the repeater's answer for a reported one. Not the
    /// same question as `lastHeard`, which is when the node was last on the
    /// air at all.
    let reportedAt: Date?
    /// When the node was last heard—by this phone for its own pins, by the
    /// reporting repeater for reported ones.
    let lastHeard: Date?
    /// What the recency filter measures: `lastHeard`, except that a repeater
    /// that gave no figure at least had the node in its table when it
    /// answered. `nil` when nothing places the node on the air at all—a
    /// node only ever imported, or one the repeater last heard "long ago".
    let heardAsOf: Date?
    /// What the node says it can do, for the capability filter. A repeater
    /// lists only repeaters, so a reported neighbor is one.
    let capabilities: MeshNodeCapabilities
    /// Whether the claims may be attributed to this node at all. A location
    /// that nothing authenticated is one any nearby transmitter could have
    /// written. A repeater's report is authenticated to the repeater, and the
    /// pin says so by its styling rather than by a warning.
    let isAttributable: Bool

    var coordinate: CLLocationCoordinate2D {
        CLLocationCoordinate2D(latitude: latitude, longitude: longitude)
    }

    /// A node known only by a hint has no role on record, so it takes the
    /// hexagon.
    var avatarShape: PeerAvatarShape { peer?.avatarShape ?? .hexagon }

    /// Whether this pin is what a repeater said rather than what the node said.
    var isReported: Bool { reportedBy != nil }

    /// Cells this coarse cover a city or more. Drawing a marker alone at that
    /// size would read as a street address.
    var isCoarse: Bool { (cellMeters ?? 0) >= 5_000 }

    func distance(from origin: CLLocationCoordinate2D) -> CLLocationDistance {
        CLLocation(latitude: latitude, longitude: longitude)
            .distance(from: CLLocation(latitude: origin.latitude, longitude: origin.longitude))
    }

    /// Whether the filters admit this pin. Any one selected capability is
    /// enough.
    func passes(
        tier: MapTierFilter,
        capabilities wanted: MeshNodeCapabilities,
        recency: MapRecencyFilter,
        now: Date
    ) -> Bool {
        tier.includes(peer)
            && (wanted.isEmpty || !wanted.isDisjoint(with: capabilities))
            && recency.admits(heardAsOf, now: now)
    }
}

/// How recently a node must have been heard to be on the map.
///
/// A position is only worth drawing while something says the node is still
/// there; one that has gone quiet for days marks where it was, not where it
/// is. The narrow default keeps the map about the mesh as it stands, and
/// the wider choices are there for finding where a node was last seen.
enum MapRecencyFilter: String, CaseIterable, Identifiable {
    case hour
    case day
    case week
    case any

    static let standard: Self = .day

    var id: Self { self }

    var label: String {
        switch self {
        case .hour: "Past hour"
        case .day: "Past day"
        case .week: "Past week"
        case .any: "Any time"
        }
    }

    private var window: TimeInterval? {
        switch self {
        case .hour: 3_600
        case .day: 86_400
        case .week: 7 * 86_400
        case .any: nil
        }
    }

    /// Whether a node last heard at `heard` counts. A node never heard
    /// counts only when any age does.
    func admits(_ heard: Date?, now: Date) -> Bool {
        guard let window else { return true }
        guard let heard else { return false }
        return now.timeIntervalSince(heard) <= window
    }

    /// The narrowest window, no narrower than this one, that admits a node
    /// last heard at `heard`.
    func widened(toAdmit heard: Date?, now: Date) -> Self {
        Self.allCases.drop { $0 != self }.first { $0.admits(heard, now: now) } ?? .any
    }
}

/// Which tier of node the map is drawing.
///
/// The map's whole subject is nodes that reported a location, and most of
/// those were heard over the air and never saved—so `all` is the default
/// and the narrower tiers are the deliberate act.
enum MapTierFilter: String, CaseIterable, Identifiable {
    case all
    case saved
    case favorites

    var id: Self { self }

    var label: String {
        switch self {
        case .all: "All nodes"
        case .saved: "Saved"
        case .favorites: "Favorites"
        }
    }

    /// Whether a pin belongs to the tier. A reported neighbor this phone
    /// does not know is in no tier but `all`: there is no row to have saved
    /// or favorited.
    func includes(_ peer: PeerSummary?) -> Bool {
        switch self {
        case .all: true
        case .saved: peer?.isSaved == true
        case .favorites: peer?.isFavorite == true
        }
    }

    /// The narrowest tier, no narrower than this one, that includes `peer`.
    func widened(toInclude peer: PeerSummary?) -> Self {
        if includes(peer) { return self }
        if self == .favorites, Self.saved.includes(peer) { return .saved }
        return .all
    }
}

/// A capability the map can filter on, paired with what to call it.
///
/// The labels match what the core renders for the same bits, so the filter
/// menu and a peer's Capabilities row never disagree.
struct MapCapabilityFilterOption: Identifiable, Hashable {
    let capability: MeshNodeCapabilities
    let label: String

    var id: UInt8 { capability.rawValue }

    static let all: [Self] = [
        Self(capability: .repeater, label: "Repeater"),
        Self(capability: .mobile, label: "Mobile"),
        Self(capability: .textMessages, label: "Text messages"),
        Self(capability: .telemetry, label: "Telemetry"),
        Self(capability: .chatRoom, label: "Chat room"),
        Self(capability: .coap, label: "CoAP"),
    ]

    /// `wanted`, with as little added as admits a node with `capabilities`:
    /// the first of its capabilities the menu offers, or no filter at all
    /// when it has none of them.
    static func widened(
        _ wanted: MeshNodeCapabilities,
        toAdmit capabilities: MeshNodeCapabilities
    ) -> MeshNodeCapabilities {
        if wanted.isEmpty || !wanted.isDisjoint(with: capabilities) { return wanted }
        guard let option = all.first(where: { capabilities.contains($0.capability) }) else { return [] }
        return wanted.union(option.capability)
    }
}

/// Where the operator is, from whichever source is wired.
///
/// Today the only answer is the companion radio's own receiver, which is why
/// it is labeled as the radio's rather than drawn as this phone's. A
/// CoreLocation provider can fill the same slot later without the map
/// changing shape.
struct MapSelfPosition: Equatable {
    let latitude: Double
    let longitude: Double
    let cellMeters: Double?
    /// What to call the source, since the map shows whose position it is.
    let sourceLabel: String

    var coordinate: CLLocationCoordinate2D {
        CLLocationCoordinate2D(latitude: latitude, longitude: longitude)
    }

    /// The radio's fix, when it has one. A receiver that is searching reports
    /// no coordinates, and there is nothing to draw until it does.
    init?(radioPosition: RadioPosition?) {
        guard let radioPosition,
              let latitude = radioPosition.latitude,
              let longitude = radioPosition.longitude
        else { return nil }
        self.latitude = latitude
        self.longitude = longitude
        cellMeters = radioPosition.cellMeters
        sourceLabel = "This radio"
    }
}

extension MapNode {
    /// Every node the core says has somewhere to be drawn, filters aside,
    /// in the core's order (own pins by row, reported pins by hint), joined
    /// to the peers read with them. Filtering is a second step
    /// (``passes``), so the unfiltered set is also what tells an empty mesh
    /// from an over-narrow filter.
    static func nodes(_ records: [MobileMapNodeRecord], peers: [PeerSummary]) -> [MapNode] {
        let byAddress = Dictionary(
            peers.map { ($0.identity.canonicalAddress, $0) },
            uniquingKeysWith: { first, _ in first }
        )
        return records.compactMap { record -> MapNode? in
            let peer = record.address.flatMap { byAddress[$0] }
            let hint = MeshNodeHint(
                bytes: record.hint,
                text: record.hintText ?? record.hint.map { String(format: "%02X", $0) }.joined()
            )
            let id: MapNodeID
            let reportedBy: PeerSummary?
            switch record.kind {
            case .own:
                // Read in the same answer as the peers, so always among them.
                guard let peer else { return nil }
                id = .peer(peer.id)
                reportedBy = nil
            case .reported:
                guard let reporter = record.reporterAddress.flatMap({ byAddress[$0] }) else { return nil }
                id = .neighbor(hint: record.hint)
                reportedBy = reporter
            }
            return MapNode(
                id: id,
                peer: peer,
                displayName: peer?.displayName ?? record.relayedName ?? hint.text,
                hint: peer?.identity.hint ?? hint,
                isFavorite: peer?.isFavorite == true,
                reportedBy: reportedBy,
                relayedName: record.relayedName,
                latitude: record.latitude,
                longitude: record.longitude,
                cellMeters: record.cellMeters,
                reportedAt: record.reportedAtMs.map(Self.date),
                lastHeard: record.lastHeardAtMs.map(Self.date),
                heardAsOf: record.heardAsOfMs.map(Self.date),
                capabilities: MeshNodeCapabilities(rawValue: record.capabilityBits),
                isAttributable: record.attributable
            )
        }
    }

    private static func date(_ milliseconds: Int64) -> Date {
        Date(timeIntervalSince1970: TimeInterval(milliseconds) / 1_000)
    }

    /// The way `route` reaches `target`, as far as the map can place it:
    /// from `origin`, through each repeater the route names, to the target.
    /// Empty when that is not enough for a line.
    ///
    /// A repeater hint is two bytes of a key: it narrows the field and never
    /// proves which node forwarded anything. So a hop is placed only when one
    /// node on the map could be it; one that several could be, or none, is
    /// left out rather than guessed at, and the line runs straight past it.
    /// A flooded or unlearned route names no path at all, and draws nothing.
    /// Without an origin the line starts at the first hop it can place.
    static func routeCoordinates(
        to target: MapNode,
        route: PeerRoute,
        origin: CLLocationCoordinate2D?,
        among nodes: [MapNode]
    ) -> [CLLocationCoordinate2D] {
        let hops: [CLLocationCoordinate2D]
        if route.heldFloodFromStart != nil {
            return []
        } else if route.isDirect {
            hops = []
        } else if route.kind == .source {
            hops = route.hints.compactMap {
                placedRepeater($0, among: nodes, excluding: target.id)?.coordinate
            }
        } else {
            return []
        }
        let coordinates = (origin.map { [$0] } ?? []) + hops + [target.coordinate]
        return coordinates.count >= 2 ? coordinates : []
    }

    /// The one node `hint` can name, or `nil` when it could name several or
    /// none. A node pinned twice—its own claim and a repeater's report of
    /// it—is still one node, and its own claim is where it says it is.
    private static func placedRepeater(
        _ hint: MeshRepeaterHint,
        among nodes: [MapNode],
        excluding excluded: MapNodeID
    ) -> MapNode? {
        guard !hint.bytes.isEmpty else { return nil }
        let candidates = nodes.filter { $0.id != excluded && $0.hint.starts(with: hint.bytes) }
        let identities = Set(candidates.map { node -> AnyHashable in
            node.peer.map { AnyHashable($0.id) } ?? AnyHashable(node.hint.bytes)
        })
        guard identities.count == 1 else { return nil }
        return candidates.first { !$0.isReported } ?? candidates.first
    }
}
