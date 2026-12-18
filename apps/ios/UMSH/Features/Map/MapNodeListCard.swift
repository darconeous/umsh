import CoreLocation
import SwiftUI

/// What the card over the map holds: the same nodes the map is drawing, in
/// the order they are nearest.
struct MapNodeListCard: View {
    let nodes: [MapNode]
    /// The map's clock tick, which the row ages are measured against.
    let now: Date
    @Binding var selectedNodeID: MapNodeID?
    let selfPosition: MapSelfPosition?
    /// Whether any node at all reported a location, regardless of filters—
    /// the difference between an empty mesh and an empty filter.
    let hasAnyLocations: Bool
    /// Whether the reader narrowed the map past its defaults.
    let isFiltered: Bool
    var isLoading = false
    let clearFilters: () -> Void
    /// Widen the map to nodes heard at any time.
    let showOlder: () -> Void
    let discoverPeers: () -> Void
    let openPeersList: () -> Void

    @Binding var radioSnapshot: RadioSnapshot
    @Binding var conversations: [DirectConversationSummary]
    var peerActions: PeerActions = .unavailable
    var messageActions: ChatMessageActions = .unavailable
    /// Open a node's page from above the list. The map passes this so the
    /// page outlives a resize that swaps the card for the sidebar; without
    /// it, the list pushes the page itself.
    var openDetails: ((PeerSummary) -> Void)? = nil

    /// The row's own tap belongs to the map—it selects and focuses, which
    /// is what a list beside a map is for. Details are a press or a swipe
    /// away rather than a control in the row, so nothing competes with the
    /// distance for the trailing edge.
    @State private var nodePendingDetail: PeerSummary?

    var body: some View {
        Group {
            if nodes.isEmpty {
                emptyState
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollViewReader { scroll in
                    List(orderedNodes) { node in
                        row(node, now: now)
                            .id(node.id)
                            .listRowBackground(
                                node.id == selectedNodeID
                                    ? Color.accentColor.opacity(0.12)
                                    : Color.clear
                            )
                    }
                    .listStyle(.plain)
                    .scrollContentBackground(.hidden)
                    .onChange(of: selectedNodeID) { _, selected in
                        guard let selected else { return }
                        withAnimation { scroll.scrollTo(selected, anchor: .top) }
                    }
                }
            }
        }
        .navigationDestination(item: $nodePendingDetail) { peer in
            PeerDetailView(
                peer: peer,
                radioSnapshot: $radioSnapshot,
                conversations: $conversations,
                actions: peerActions,
                messageActions: messageActions
            )
            // Already on the map: going back to it is enough, with the node
            // selected.
            .environment(\.showOnMap) { peer in
                nodePendingDetail = nil
                selectedNodeID = .peer(peer.id)
            }
        }
    }

    /// Nearest first, since the distance is what the row leads with—and by
    /// name when there is nothing to measure from, which at least does not
    /// reorder itself as nodes are heard.
    private var orderedNodes: [MapNode] {
        guard let selfPosition else {
            return nodes.sorted {
                $0.displayName.localizedCaseInsensitiveCompare($1.displayName)
                    == .orderedAscending
            }
        }
        return nodes
            .map { ($0, $0.distance(from: selfPosition.coordinate)) }
            .sorted { $0.1 < $1.1 }
            .map(\.0)
    }

    // MARK: - Rows

    private func row(_ node: MapNode, now: Date) -> some View {
        PeerRow(
            hint: node.hint,
            shape: node.avatarShape,
            title: node.displayName,
            subtitle: subtitle(node, now: now),
            showsFavoriteStar: node.isFavorite
        ) {
            if !node.isAttributable {
                Image(systemName: "exclamationmark.triangle.fill")
                    .font(.caption2)
                    .foregroundStyle(.orange)
                    .accessibilityLabel("Location unverified")
            } else if node.isReported {
                Image(systemName: "antenna.radiowaves.left.and.right")
                    .font(.caption2)
                    .foregroundStyle(Color(uiColor: .secondaryLabel))
                    .accessibilityLabel("Position reported by a repeater")
            }
        } trailing: {
            if let distance = distanceText(node) {
                Text(distance)
                    .monospacedDigit()
            }
        }
        .contentShape(.rect)
        .onTapGesture { selectedNodeID = node.id }
        // The tap belongs to the map—select and focus—so the deeper
        // commitment gets the longer gesture, as a menu rather than a bare
        // `onLongPressGesture`. The recognizer navigates on its own but draws
        // nothing: no lift, no blur, no haptic, so a press that has not yet
        // fired is indistinguishable from a row that ignores presses. The
        // menu is the system's own press treatment, and it is the same one
        // the coordinate readouts elsewhere in the app already use.
        .coordinateActions(
            latitude: node.latitude,
            longitude: node.longitude,
            fractionDigits: LocationPresentation.coordinateDecimals(cellMeters: node.cellMeters),
            pinName: node.displayName
        ) {
            // A neighbor known only by a hint has no page: a hint is not a
            // key to address, and there is nothing behind it to show.
            if let peer = node.peer {
                Button("Details", systemImage: "info.circle") {
                    showDetails(peer)
                }
            }
        }
        // The tap gesture confers nothing on VoiceOver: without the trait
        // the row reads as static text, and Details would exist only in a
        // menu and a swipe nobody is told about.
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(.isButton)
        .accessibilityAction { selectedNodeID = node.id }
        .modifier(NodeDetailsAffordances(peer: node.peer, open: showDetails))
    }

    private func showDetails(_ peer: PeerSummary) {
        if let openDetails {
            openDetails(peer)
        } else {
            nodePendingDetail = peer
        }
    }

    /// How far off the node claims to be, from wherever we are.
    ///
    /// `nil` when there is nothing to measure from—no companion radio, or
    /// one that has yet to get a fix. A dash would imply zero.
    private func distanceText(_ node: MapNode) -> String? {
        guard let selfPosition else { return nil }
        return LocationPresentation.distanceText(
            meters: node.distance(from: selfPosition.coordinate)
        )
    }

    /// One age—when the node was last on the air—and a second only when
    /// it earns its place: a location claim that predates the last contact
    /// by more than four hours means a node that is reachable but may no
    /// longer be where it said. Two agreeing ages would say the same thing
    /// twice, and a row that was only ever imported has no honest age at
    /// all: the bundle's own timestamp is not when it was added, and nothing
    /// records that.
    ///
    /// `now` is the map's timeline tick, so each age is read against it.
    private func subtitle(_ node: MapNode, now: Date) -> String? {
        if let reporter = node.reportedBy {
            // Second-hand: who said so, and when they last heard the node.
            let name = reporter.displayName
            guard let heard = node.lastHeard else {
                return String(localized: "Reported by \(name)", comment: "Map list subtitle for a node another node reported. The placeholder is the reporter's name.")
            }
            let age = AgePresentation.text(since: heard, now: now)
            return String(localized: "Reported by \(name) · heard \(age)", comment: "Map list subtitle for a node another node reported. The placeholders are the reporter's name and when it last heard the node, such as 5 min. ago.")
        }
        guard let heard = node.lastHeard else { return nil }
        let age = AgePresentation.text(since: heard, now: now)
        if let reported = node.reportedAt,
           heard.timeIntervalSince(reported) > 4 * 3_600
        {
            let reportedAge = AgePresentation.text(since: reported, now: now)
            return String(localized: "Heard \(age) · location from \(reportedAge)", comment: "Map list subtitle. The placeholders are when the node was last heard and when its location was reported, each an age such as 5 min. ago.")
        }
        return String(localized: "Heard \(age)", comment: "When a node was last heard. The placeholder is an age, such as 5 min. ago or just now.")
    }

    // MARK: - Empty states

    @ViewBuilder
    private var emptyState: some View {
        if isLoading, !hasAnyLocations {
            ContentUnavailableView {
                ProgressView()
                    .accessibilityLabel("Loading nodes")
            } description: {
                Text("Loading nodes…")
            }
        } else if hasAnyLocations, isFiltered {
            ContentUnavailableView {
                Label("No nodes match", systemImage: "line.3.horizontal.decrease.circle")
            } description: {
                Text("Nodes have reported locations, but none of them pass the current filters.")
            } actions: {
                Button("Clear filters", action: clearFilters)
                    .buttonStyle(.borderedProminent)
            }
        } else if hasAnyLocations {
            // Unfiltered and still empty: only the default recency is
            // holding the nodes back, and clearing filters would not help.
            ContentUnavailableView {
                Label("No recent locations", systemImage: "clock")
            } actions: {
                Button("Show older", action: showOlder)
                    .buttonStyle(.borderedProminent)
            }
        } else {
            ContentUnavailableView {
                Label("No reported locations", systemImage: "map")
            } description: {
                Text(
                    "Locations reported by observed nodes will appear here with their precision and age."
                )
            } actions: {
                Button("Discover peers", action: discoverPeers)
                    .buttonStyle(.borderedProminent)
                Button("Show list", action: openPeersList)
            }
        }
    }
}

/// The swipe and the VoiceOver action that open a node's page, present only
/// when there is a page: a reported neighbor this phone does not know has
/// none. A modifier rather than two conditionals in the row, so the row's
/// view identity does not change with what it is showing.
private struct NodeDetailsAffordances: ViewModifier {
    let peer: PeerSummary?
    let open: (PeerSummary) -> Void

    func body(content: Content) -> some View {
        if let peer {
            content
                .accessibilityAction(named: "Details") { open(peer) }
                .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                    Button {
                        open(peer)
                    } label: {
                        Label("Details", systemImage: "info.circle")
                    }
                    .tint(.blue)
                }
        } else {
            content
        }
    }
}
