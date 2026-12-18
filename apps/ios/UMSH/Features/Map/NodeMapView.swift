import MapKit
import SwiftUI

/// Where the mesh is, as opposed to who is in it.
///
/// Deliberately separate from the peer list rather than a second presentation
/// of it. What belongs here is every node that has reported a location—
/// mostly nodes heard over the air and never saved—so the peer list is not
/// the set being drawn, and a toggle above the peer list would say it was.
/// The tier filter narrows to saved or favorite nodes on request, but the
/// default is the whole set.
struct NodeMapView: View {
    @Binding var radioSnapshot: RadioSnapshot
    @Binding var conversations: [DirectConversationSummary]
    /// Every node with somewhere to be drawn, filters aside: the nodes'
    /// own claims, and positions repeaters reported for nodes that made
    /// none.
    let nodes: [MapNode]
    /// Whether launch bootstrap is still running, so an empty map reads as
    /// "not read yet" rather than "nothing is out there".
    var isLoading = false
    var peerActions: PeerActions = .unavailable
    var messageActions: ChatMessageActions = .unavailable
    /// Send the reader to the Peers tab, for the empty state's way out.
    var openPeersList: () -> Void = {}
    var openConversation: (DirectConversationSummary) -> Void = { _ in }
    /// Open the Discover Peers sheet, which the app root owns and presents.
    var discoverPeers: () -> Void = {}
    /// Ask the radio where it is. Driven on a cadence by
    /// ``RadioPositionPoll``—the radio never volunteers this.
    var refreshPosition: (() async -> Void)? = nil
    /// A node to select and fly to, by its row: set from elsewhere in the
    /// app—a peer page's map—and cleared here once taken.
    @Binding var focusRequest: Int64?
    /// Where the map is and what it has open, kept by the window; see
    /// ``MapPlace``.
    @Bindable var place: MapPlace

    @AppStorage("map.tier") private var tierFilter: MapTierFilter = .all
    /// The capability filter, as raw bits. `AppStorage` stores what it can
    /// store; the typed set is one initializer away and nothing else sees
    /// this number.
    @AppStorage("map.capabilities") private var capabilityFilterBits = 0
    @AppStorage("map.recency") private var recencyFilter: MapRecencyFilter = .standard
    @State private var cardDetent: MapCardDetent = .peek
    @State private var viewport = MapViewport()
    /// The map's clock; see `body`.
    @State private var now = Date.now

    @Environment(\.horizontalSizeClass) private var sizeClass
    @Environment(\.layoutDirection) private var layoutDirection
    @State private var cameraTicker = MapCameraTicker()
    /// The route to the selected node, for its callout and the line drawn
    /// to it.
    @State private var selectedRoute: LoadedRoute?
    /// Bumped when a screen opened from the callout may have moved the
    /// route, so it is read again.
    @State private var routeRevision = 0
    /// The node's page has just opened or closed beside the map, so the
    /// next change of the map's width re-centers the selected node in what
    /// is left. Only then: a rotation must not undo a pan.
    @State private var refocusesOnResize = false
    @State private var isOpeningConversation = false
    @State private var pingPeer: PeerSummary?
    @State private var failure: FailureNotice?

    /// What a focused node keeps clear above it for its callout.
    private static let calloutClearance: CGFloat = 160

    /// Enough of the card for the grabber, the header, and one whole row. A
    /// shorter peek saves a little map and cuts the first row through the
    /// middle of its text, which reads as a rendering fault rather than as
    /// more to come—and everything the 132 points hold is text, so the
    /// height has to grow with the reader's type size or large text
    /// recreates that fault.
    @ScaledMetric(relativeTo: .body) private var cardPeekHeight: CGFloat = 132

    /// What the camera has to aim around.
    ///
    /// The map draws edge to edge while the card rests on the tab bar, so the
    /// part of the map anyone can actually see is neither the map's frame nor
    /// the layout region: it is the map less whatever the card covers.
    private struct MapViewport: Equatable {
        /// The map's own size, safe areas included—it ignores them.
        var mapSize: CGSize = .zero
        /// The region the card's detents are a fraction of.
        var cardRegionHeight: CGFloat = 0
        /// The strip below that region, which the card also spans.
        var bottomInset: CGFloat = 0
        /// The bars over the map's top edge, and the safe areas at its
        /// sides, which the regular-width layout aims around.
        var topInset: CGFloat = 0
        var leadingInset: CGFloat = 0
        var trailingInset: CGFloat = 0
    }

    /// What covers the map's edges, for the camera to aim around. Sides by
    /// the compass rather than by reading direction: a region's longitude
    /// runs west to east whichever way the text does.
    private struct MapObscuring {
        var size: CGSize
        var top: CGFloat = 0
        var bottom: CGFloat = 0
        var left: CGFloat = 0
        var right: CGFloat = 0
    }

    private var capabilityFilter: MeshNodeCapabilities {
        MeshNodeCapabilities(rawValue: UInt8(truncatingIfNeeded: capabilityFilterBits))
    }

    /// Whether anything other than the defaults is narrowing the map. The
    /// default recency is not a filter the reader chose, so it is not one
    /// to name or to clear.
    private var isFiltered: Bool {
        tierFilter != .all || !capabilityFilter.isEmpty || recencyFilter != .standard
    }

    private var selfPosition: MapSelfPosition? {
        MapSelfPosition(radioPosition: radioSnapshot.position)
    }

    var body: some View {
        // One clock for the map and its list. The minute tick is what ages a
        // quiet node off the map and keeps "51m ago" true: nothing else
        // re-renders a quiet mesh. The task ends off screen, so other tabs
        // pay nothing.
        //
        // A task rather than a `TimelineView`: a timeline at the root of a
        // navigation stack whose bar is laid out for a regular width sends
        // the bar and the timeline into a layout loop that never settles.
        content(now: now)
            .task { await tickEveryMinute() }
        // The map is the one screen that keeps asking: it draws the radio's
        // marker and measures every row's distance from it. A radio with no
        // receiver has nothing to answer with, so it is never asked.
        .radioPositionPoll(
            isNeeded: radioSnapshot.provisioning?.supportsGnss == true,
            sample: refreshPosition
        )
        .sheet(item: $pingPeer) { peer in
            PingSheet(
                peer: peer,
                actions: peerActions,
                radioName: radioSnapshot.name,
                history: Binding(
                    get: { place.pingHistories[peer.id] ?? [] },
                    set: { place.pingHistories[peer.id] = $0 }
                ),
                browsing: peerBrowsing,
                onRouteChanged: { routeRevision &+= 1 }
            )
            .presentationSizing(.form)
        }
        .failureAlert($failure)
    }

    /// A node's page, pushed over the map where the width is compact.
    private func compactDestinations(_ content: some View) -> some View {
        content
            .navigationDestination(item: $place.detailPeer) { peer in
                PeerDetailView(
                    peer: peer,
                    radioSnapshot: $radioSnapshot,
                    conversations: $conversations,
                    actions: peerActions,
                    messageActions: messageActions
                )
                // Already on the map: going back to it is enough, with the
                // node selected.
                .environment(\.showOnMap) { peer in
                    place.detailPeer = nil
                    place.selectedNodeID = .peer(peer.id)
                }
            }
    }

    /// A node's page beside the map where the width is regular, so the map
    /// stays in view. It follows the selection while it is open.
    private var detailInspector: some View {
        NavigationStack {
            if let peer = place.detailPeer {
                detailPage(peer, layout: .inspector)
            }
        }
        .inspectorColumnWidth(min: InspectorRoom.inspectorWidth, ideal: 360, max: 480)
        // The map narrows as this opens and widens as it closes.
        .onAppear { refocusesOnResize = true }
        .onDisappear { refocusesOnResize = true }
    }

    /// The node's page over the map, where beside it would leave the map no
    /// room.
    private var detailSheet: some View {
        NavigationStack {
            if let peer = place.detailPeer {
                detailPage(peer, layout: .list)
                    .toolbar {
                        ToolbarItem(placement: .cancellationAction) {
                            Button("Done") { place.detailPeer = nil }
                        }
                    }
            }
        }
    }

    private func detailPage(_ peer: PeerSummary, layout: PeerPageLayout) -> some View {
        PeerDetailView(
            peer: peer,
            radioSnapshot: $radioSnapshot,
            conversations: $conversations,
            actions: peerActions,
            messageActions: messageActions,
            layout: layout
        )
        // The map is already behind it: selecting the node is enough.
        .environment(\.showOnMap) { peer in
            place.selectedNodeID = .peer(peer.id)
        }
        .id(peer.id)
        .navigationBarTitleDisplayMode(.inline)
    }

    /// Whether the selected node's page is open beside the map.
    private func detailShown(for selected: MapNode?) -> Binding<Bool> {
        Binding(
            get: { place.detailPeer != nil },
            set: { shown in place.detailPeer = shown ? selected?.peer : nil }
        )
    }

    /// Keeps `viewport` to `content`'s geometry, where the camera can reach
    /// it: framing and focusing happen in `onChange`, long after the layout
    /// pass that knew the size. `content` keeps the safe area and the map
    /// behind it does not.
    private func tracksViewport(_ content: some View, nodes: [MapNode]) -> some View {
        content
            .onGeometryChange(for: MapViewport.self) { proxy in
                MapViewport(
                    mapSize: CGSize(
                        width: proxy.size.width,
                        height: proxy.size.height
                            + proxy.safeAreaInsets.top
                            + proxy.safeAreaInsets.bottom
                    ),
                    cardRegionHeight: proxy.size.height,
                    bottomInset: proxy.safeAreaInsets.bottom,
                    topInset: proxy.safeAreaInsets.top,
                    leadingInset: proxy.safeAreaInsets.leading,
                    trailingInset: proxy.safeAreaInsets.trailing
                )
            } action: { newViewport in
                // The first framing may have run before the map had a size,
                // in which case it was uncorrected. Nothing later re-frames,
                // so the arrival of a size is the only chance to put that
                // right—and only that first arrival, or a rotation would
                // yank a pan.
                let wasUnknown = viewport.mapSize == .zero
                let wasWidth = viewport.mapSize.width
                viewport = newViewport
                if wasUnknown { frameNodesIfNeeded(nodes) }
                if refocusesOnResize, newViewport.mapSize.width != wasWidth {
                    refocusesOnResize = false
                    if let node = nodes.first(where: { $0.id == place.selectedNodeID }) {
                        focus(on: node)
                    }
                }
            }
    }

    /// Keeps `now` current to the minute, as `TimelineView(.everyMinute)`
    /// would: once on appearing, then at the top of every minute.
    private func tickEveryMinute() async {
        while !Task.isCancelled {
            now = .now
            let next = Calendar.current.nextDate(
                after: now,
                matching: DateComponents(second: 0),
                matchingPolicy: .nextTime
            ) ?? now.addingTimeInterval(60)
            try? await Task.sleep(for: .seconds(next.timeIntervalSince(now)))
        }
    }

    private func content(now: Date) -> some View {
        let drawable = self.nodes
        let nodes = drawable.filter {
            $0.passes(
                tier: tierFilter,
                capabilities: capabilityFilter,
                recency: recencyFilter,
                now: now
            )
        }

        // Where the width is regular the list is a sidebar beside the map
        // rather than a card over it. Both layouts share the selection,
        // the filters and the camera.
        return Group {
            if sizeClass == .regular {
                regularLayout(nodes: nodes, hasAnyLocations: !drawable.isEmpty, now: now)
            } else {
                compactDestinations(
                    tracksViewport(
                        compactLayout(nodes: nodes, hasAnyLocations: !drawable.isEmpty, now: now),
                        nodes: nodes
                    )
                )
                    .navigationTitle("Map")
                    .navigationBarTitleDisplayMode(.inline)
                    .toolbar {
                        ToolbarItem(placement: .topBarTrailing) { filterMenu }
                    }
            }
        }
        .onAppear {
            frameNodesIfNeeded(nodes)
            revealEmptyStateIfNeeded(nodes)
        }
        .onChange(of: nodes.isEmpty) { _, isEmpty in
            if isEmpty {
                revealEmptyStateIfNeeded(nodes)
            } else {
                frameNodesIfNeeded(nodes)
            }
        }
        .onChange(of: place.selectedNodeID) { _, selected in
            guard let node = nodes.first(where: { $0.id == selected }) else { return }
            focus(on: node)
            // The page beside the map follows the selection. A node with no
            // page closes it.
            if sizeClass == .regular, place.detailPeer != nil {
                place.detailPeer = node.peer
            }
        }
        .onChange(of: focusRequest, initial: true) { _, request in
            guard let request else { return }
            focusRequest = nil
            // Taken as the reader's own choice: the automatic framing must
            // not come along afterwards and pull the camera off it.
            place.hasFramedNodes = true
            place.selectedNodeID = .peer(request)
            if let node = drawable.first(where: { $0.id == .peer(request) }) {
                reveal(node, now: now)
                focus(on: node)
            }
        }
    }

    /// The map full-screen with the list as a card over it, where the width
    /// is compact.
    private func compactLayout(nodes: [MapNode], hasAnyLocations: Bool, now: Date) -> some View {
        // The card is the content and the map is its background,
        // rather than the two being stacked. A `Map` gives up the
        // safe area so it can draw edge to edge, and anything stacked
        // with it inherits that and lands under the tab bar—but a
        // background does not affect what it sits behind. So the map
        // still fills the screen while the card keeps the safe area,
        // resting on the tab bar's top edge with every tab reachable
        // at any detent.
        //
        // The reader supplies the card's ceiling: the card is what
        // would create an inset, so measuring the region from inside
        // it would be circular.
        GeometryReader { proxy in
            // The reader's child region stops at the floating tab
            // bar; the card opts past that boundary so its glass and
            // its list run to the screen's bottom edge, the way Find
            // My's sheet does—rows show frosted through the bar, and
            // a matching scroll margin (applied inside the card) lets
            // every row scroll clear of it.
            let tabBar = proxy.safeAreaInsets.bottom
            card(
                nodes: nodes,
                hasAnyLocations: hasAnyLocations,
                now: now,
                availableHeight: proxy.size.height,
                bottomInset: tabBar
            )
                .frame(
                    maxWidth: .infinity,
                    maxHeight: .infinity,
                    alignment: .bottom
                )
                .ignoresSafeArea(.container, edges: .bottom)
        }
        .background {
            map(nodes: nodes)
                .ignoresSafeArea()
        }
    }

    private func map(
        nodes: [MapNode],
        routeLine: [CLLocationCoordinate2D] = []
    ) -> some View {
        Map(position: $place.camera, selection: $place.selectedNodeID) {
            if !routeLine.isEmpty {
                // Dotted: the line joins the hops the map could place, and
                // says no more than that about the ground in between.
                MapPolyline(coordinates: routeLine)
                    .stroke(
                        Color.accentColor.opacity(0.75),
                        style: StrokeStyle(lineWidth: 3, lineCap: .round, dash: [1, 7])
                    )
            }
            ForEach(nodes) { node in
                MapNodeContent(
                    node: node,
                    isSelected: node.id == place.selectedNodeID,
                    drawsCell: shouldDrawCell(node)
                )
            }
            if let selfPosition {
                // The nodes' rule—coarse or selected—does not transfer:
                // the self marker cannot be selected, so any cell big enough
                // to see gets drawn. Below ~100 m the circle is smaller than
                // the marker at any zoom the map spends time at.
                if let cellMeters = selfPosition.cellMeters, cellMeters >= 100 {
                    MapCircle(center: selfPosition.coordinate, radius: cellMeters / 2)
                        .foregroundStyle(Color.accentColor.opacity(0.10))
                        .stroke(Color.accentColor.opacity(0.35), lineWidth: 1)
                }
                // Unlike the nodes', this title stays visible: the marker is
                // the one thing on the map that is not a peer, and the label
                // is what says whose position it is—the radio's, not this
                // phone's.
                Annotation(selfPosition.sourceLabel, coordinate: selfPosition.coordinate) {
                    MapSelfPositionMarker()
                }
            }
        }
        .mapControls {
            MapCompass()
            MapScaleView()
        }
    }

    // MARK: - The card

    private func card(
        nodes: [MapNode],
        hasAnyLocations: Bool,
        now: Date,
        availableHeight: CGFloat,
        bottomInset: CGFloat
    ) -> some View {
        MapBottomCard(
            detent: $cardDetent,
            availableHeight: availableHeight,
            bottomInset: bottomInset,
            peekHeight: cardPeekHeight
        ) {
            cardHeader(nodes: nodes)
        } content: {
            nodeList(nodes: nodes, hasAnyLocations: hasAnyLocations, now: now)
        }
    }

    /// The list the card and the sidebar both hold.
    private func nodeList(nodes: [MapNode], hasAnyLocations: Bool, now: Date) -> some View {
        MapNodeListCard(
            nodes: nodes,
            now: now,
            selectedNodeID: $place.selectedNodeID,
            selfPosition: selfPosition,
            hasAnyLocations: hasAnyLocations,
            isFiltered: isFiltered,
            isLoading: isLoading,
            clearFilters: clearFilters,
            showOlder: { recencyFilter = .any },
            discoverPeers: discoverPeers,
            openPeersList: openPeersList,
            radioSnapshot: $radioSnapshot,
            conversations: $conversations,
            peerActions: peerActions,
            messageActions: messageActions,
            openDetails: { place.detailPeer = $0 }
        )
    }

    // MARK: - Regular width

    /// The list as a sidebar, with the section control in its bar, beside
    /// the map and a callout over the selected node.
    private func regularLayout(nodes: [MapNode], hasAnyLocations: Bool, now: Date) -> some View {
        let selected = nodes.first { $0.id == place.selectedNodeID }
        let route = selected.flatMap(loadedRoute(to:))
        return TabSplitView(barButtons: 1) { // Filter
            nodeList(nodes: nodes, hasAnyLocations: hasAnyLocations, now: now)
                .modifier(SidebarHeaderBar { cardHeader(nodes: nodes).padding(.vertical, 8) })
                .navigationTitle("Map")
                .toolbar {
                    ToolbarItem(placement: .topBarTrailing) { filterMenu }
                }
        } detail: {
            NavigationStack {
                // The map is the background for the card's reason: the
                // holder keeps the safe area, so its geometry says what the
                // bars cover, while the map runs under them.
                tracksViewport(
                    Color.clear
                        .allowsHitTesting(false)
                        .background {
                            MapReader { proxy in
                                map(nodes: nodes, routeLine: routeLine(to: selected, route: route))
                                    .onMapCameraChange(frequency: .continuous) { _ in
                                        cameraTicker.revision &+= 1
                                    }
                                    .overlay {
                                        if let selected {
                                            MapCalloutAnchor(
                                                proxy: proxy,
                                                coordinate: selected.coordinate,
                                                ticker: cameraTicker
                                            ) {
                                                callout(for: selected, route: route, now: now)
                                            }
                                        }
                                    }
                            }
                            .ignoresSafeArea()
                        },
                    nodes: nodes
                )
                // The node the callout is over, until its page is open beside
                // the map, which names it itself.
                .windowTitle(selected?.displayName)
                .modifier(InspectorOrSheet(
                    isPresented: detailShown(for: selected),
                    sheet: { detailSheet },
                    inspector: { detailInspector }
                ))
                // Outside the inspector: toolbar items declared inside it do
                // not reach the bar.
                .radioToolbar()
                .toolbar {
                    ToolbarItem(placement: .topBarTrailing) {
                        Button {
                            detailShown(for: selected).wrappedValue.toggle()
                        } label: {
                            Label {
                                Text("Details", comment: "Map toolbar button: show or hide the selected node's page beside the map.")
                            } icon: {
                                Image(systemName: "sidebar.trailing")
                            }
                        }
                        .disabled(place.detailPeer == nil && selected?.peer == nil)
                    }
                }
            }
        }
        // Keyed like the peer page's read: anything heard from the node is
        // what teaches a route, so the cached one is stale exactly then.
        .task(id: RouteKey(peer: selected?.peer, revision: routeRevision)) {
            await loadRoute(to: selected?.peer)
        }
    }

    private func callout(for node: MapNode, route: PeerRoute?, now: Date) -> MapNodeCallout {
        let subtitle = calloutSubtitle(node, route: route, now: now)
        guard let peer = node.peer else {
            return MapNodeCallout(node: node, subtitle: subtitle)
        }
        let verbs = calloutVerbs(for: peer)
        return MapNodeCallout(
            node: node,
            subtitle: subtitle,
            message: verbs.contains(.message) ? { Task { await message(peer) } } : nil,
            isOpeningConversation: isOpeningConversation,
            ping: verbs.contains(.ping) ? { pingPeer = peer } : nil,
            details: { place.detailPeer = peer }
        )
    }

    /// The peer page's Message and Ping, offered on the terms it offers
    /// them: by what the node advertises, and Message only for a node this
    /// phone keeps a row for.
    private func calloutVerbs(for peer: PeerSummary) -> [PeerVerb] {
        var availability = PeerVerb.Availability(peerActions)
        availability.message = availability.message && peerActions.knownPeers.contains {
            $0.identity.canonicalAddress == peer.identity.canonicalAddress
        }
        return PeerVerb.offered(for: peer, availability: availability)
    }

    /// When the node was heard, or who placed it; how far it is; and how
    /// many hops away—each only when known, and the hops not for a direct
    /// route, as on the peer page.
    private func calloutSubtitle(_ node: MapNode, route: PeerRoute?, now: Date) -> String? {
        var facts: [String] = []
        if let reporter = node.reportedBy {
            let name = reporter.displayName
            facts.append(String(localized: "Reported by \(name)", comment: "Map list subtitle for a node another node reported. The placeholder is the reporter's name."))
        } else if let heard = node.lastHeard {
            facts.append(AgePresentation.text(since: heard, now: now))
        }
        if let selfPosition {
            facts.append(LocationPresentation.distanceText(meters: node.distance(from: selfPosition.coordinate)))
        }
        if let route, let hops = route.hopCount, !route.isDirect {
            facts.append(RoutePresentation.hopsText(Int(hops)))
        }
        return facts.dropFirst().reduce(facts.first) { line, fact in
            line.map {
                String(
                    localized: "\($0) · \(fact)",
                    comment: "Facts about a node side by side on its map callout, such as when it was heard, how far it is, and how many hops."
                )
            }
        }
    }

    private func loadedRoute(to node: MapNode) -> PeerRoute? {
        guard let peer = node.peer, let selectedRoute, selectedRoute.peerID == peer.id else { return nil }
        return selectedRoute.route
    }

    private func routeLine(to node: MapNode?, route: PeerRoute?) -> [CLLocationCoordinate2D] {
        guard let node, let route else { return [] }
        return MapNode.routeCoordinates(
            to: node,
            route: route,
            origin: selfPosition?.coordinate,
            among: self.nodes
        )
    }

    private func loadRoute(to peer: PeerSummary?) async {
        guard let peer, !peer.isUlcpDevice, let loadRoute = peerActions.loadRoute else {
            selectedRoute = nil
            return
        }
        let route = await loadRoute(peer)
        guard !Task.isCancelled else { return }
        selectedRoute = LoadedRoute(peerID: peer.id, route: route)
    }

    private func message(_ peer: PeerSummary) async {
        guard let startConversation = peerActions.startConversation, !isOpeningConversation else { return }
        isOpeningConversation = true
        defer { isOpeningConversation = false }
        do {
            openConversation(try await startConversation(peer))
        } catch {
            failure = FailureNotice(
                String(localized: "Conversation Unavailable", comment: "Alert title."),
                error
            )
        }
    }

    /// How Ping and Route open another node: by pushing its page, as they do
    /// from a peer page, laid out like the one the list's Details pushes.
    private var peerBrowsing: RemotePeerBrowsing {
        let layout: PeerPageLayout = sizeClass == .regular ? .wide : .list
        return RemotePeerBrowsing(knownPeers: peerActions.knownPeers) { peer in
            AnyView(
                PeerDetailView(
                    peer: peer,
                    radioSnapshot: $radioSnapshot,
                    conversations: $conversations,
                    actions: peerActions,
                    messageActions: messageActions,
                    layout: layout
                )
            )
        }
    }

    /// The count, plus what is being left out—but only when something is.
    /// Unfiltered, naming the whole set again would say nothing, and one
    /// line is one line the list does not get.
    private func cardHeader(nodes: [MapNode]) -> some View {
        Text(cardHeaderText(nodes: nodes))
            .font(.headline)
            .lineLimit(1)
            .frame(maxWidth: .infinity)
            .padding(.horizontal)
    }

    private func cardHeaderText(nodes: [MapNode]) -> String {
        let count = nodes.count == 1 ? "1 node" : "\(nodes.count) nodes"
        var parts = [count]
        if tierFilter != .all { parts.append(tierFilter.label) }
        // "or", because that is what the filter does: any selected
        // capability admits a node. Dots would read as all-of.
        let capabilities = MapCapabilityFilterOption.all
            .filter { capabilityFilter.contains($0.capability) }
            .map(\.label)
        if !capabilities.isEmpty {
            parts.append(capabilities.joined(separator: " or "))
        }
        if recencyFilter != .standard { parts.append(recencyFilter.label) }
        return parts.joined(separator: " · ")
    }

    // MARK: - Filters

    private var filterMenu: some View {
        Menu {
            Picker("Show", selection: $tierFilter) {
                ForEach(MapTierFilter.allCases) { filter in
                    Text(filter.label).tag(filter)
                }
            }
            .pickerStyle(.inline)
            Picker("Heard", selection: $recencyFilter) {
                ForEach(MapRecencyFilter.allCases) { filter in
                    Text(filter.label).tag(filter)
                }
            }
            .pickerStyle(.inline)
            // A section rather than a submenu, because a submenu cannot be
            // used for this: selecting inside one always collapses it back
            // to its parent, so choosing three capabilities meant opening
            // it three times. Flat, every toggle leaves the menu exactly
            // where it was, which is what a multiple choice needs.
            Section("Capabilities") {
                Toggle(
                    "Any capability",
                    isOn: Binding(
                        get: { capabilityFilter.isEmpty },
                        // Turning it off names no capability to filter on,
                        // so there is nothing to do; selecting one of the
                        // six below is what turns it off.
                        set: { isOn in if isOn { capabilityFilterBits = 0 } }
                    )
                )
                ForEach(MapCapabilityFilterOption.all) { option in
                    Toggle(
                        option.label,
                        isOn: Binding(
                            get: { capabilityFilter.contains(option.capability) },
                            set: { _ in toggle(option.capability) }
                        )
                    )
                }
            }
            if isFiltered {
                Divider()
                Button("Clear filters", action: clearFilters)
            }
        } label: {
            Label(
                "Filter",
                systemImage: isFiltered
                    ? "line.3.horizontal.decrease.circle.fill"
                    : "line.3.horizontal.decrease.circle"
            )
        }
        // Without this every toggle closes the menu, which for a filter
        // that is meant to be built up a piece at a time makes the second
        // piece cost a full reopen. Selecting a tier no longer closes the
        // menu either; that is the price, and it is small.
        .menuActionDismissBehavior(.disabled)
    }

    private func toggle(_ capability: MeshNodeCapabilities) {
        var bits = capabilityFilter
        if bits.contains(capability) {
            bits.remove(capability)
        } else {
            bits.insert(capability)
        }
        capabilityFilterBits = Int(bits.rawValue)
    }

    /// Widen each filter that hides `node` just far enough to show it: the
    /// reader asked to see this node, and a map that flies to an empty spot
    /// answers nothing.
    private func reveal(_ node: MapNode, now: Date) {
        tierFilter = tierFilter.widened(toInclude: node.peer)
        capabilityFilterBits = Int(
            MapCapabilityFilterOption.widened(capabilityFilter, toAdmit: node.capabilities).rawValue
        )
        recencyFilter = recencyFilter.widened(toAdmit: node.heardAsOf, now: now)
    }

    private func clearFilters() {
        tierFilter = .all
        capabilityFilterBits = 0
        recencyFilter = .standard
    }

    // MARK: - Camera

    /// A cell this coarse covers a city or more; a marker on its own would
    /// read as an address the node never gave. Finer cells draw their circle
    /// only when selected, so a crowded map stays legible. A position a
    /// repeater reported always draws its cell: the uncertainty is the point
    /// of showing a second-hand pin at all.
    private func shouldDrawCell(_ node: MapNode) -> Bool {
        node.isCoarse || node.isReported || node.id == place.selectedNodeID
    }

    /// A card at its lowest with nothing in it shows a count and no reason
    /// for it. Lift it far enough that the explanation and its way out are
    /// on screen. The sidebar beside a wide map has no lowest, so it is left
    /// alone—a detent moved there would greet the reader back at the card.
    private func revealEmptyStateIfNeeded(_ nodes: [MapNode]) {
        guard sizeClass != .regular, nodes.isEmpty, cardDetent == .peek else { return }
        cardDetent = .half
    }

    private func frameNodesIfNeeded(_ nodes: [MapNode]) {
        guard !place.hasFramedNodes else { return }
        var coordinates = nodes.map(\.coordinate)
        if let selfPosition { coordinates.append(selfPosition.coordinate) }
        guard let region = Self.region(fitting: coordinates) else { return }
        // A frame around the radio alone is provisional: the mesh has not
        // arrived yet, and latching now would strand the camera on one
        // antenna when it does. Only a frame that holds nodes is the one
        // the camera keeps.
        place.hasFramedNodes = !nodes.isEmpty
        place.camera = .region(regionClearing(region, obscuring(at: cardDetent, clearingCallout: false)))
    }

    private func focus(on node: MapNode) {
        // The card lifts out of a tall detent as part of focusing, so the
        // camera aims around where the card is going rather than where the
        // tap found it. Beside a wide map there is no card to move.
        let isRegular = sizeClass == .regular
        let detent: MapCardDetent = !isRegular && cardDetent == .tall ? .half : cardDetent
        // Zoom to the cell, not to the street: a node that named a 10 km
        // square has not told us which building it is in.
        let span = max(node.cellMeters ?? 0, 400) * 4
        let region = regionClearing(
            MKCoordinateRegion(
                center: node.coordinate,
                latitudinalMeters: span,
                longitudinalMeters: span
            ),
            obscuring(at: detent, clearingCallout: true)
        )
        withAnimation(.spring(response: 0.4, dampingFraction: 0.9)) {
            place.camera = .region(region)
        }
        if !isRegular { cardDetent = detent }
    }

    /// What covers the map: the card at `detent` across its bottom, or,
    /// where the width is regular, the bars across its top—plus room over a
    /// focused node for its callout.
    ///
    /// The card's resting height and not the live one: this aims a camera,
    /// and a drag in progress is not where the card is going to end up.
    private func obscuring(at detent: MapCardDetent, clearingCallout: Bool) -> MapObscuring {
        guard sizeClass == .regular else {
            return MapObscuring(
                size: viewport.mapSize,
                bottom: detent.height(
                    availableHeight: viewport.cardRegionHeight,
                    peekHeight: cardPeekHeight
                ) + viewport.bottomInset
            )
        }
        let leading = viewport.leadingInset
        let trailing = viewport.trailingInset
        let isLeftToRight = layoutDirection == .leftToRight
        return MapObscuring(
            size: CGSize(
                width: viewport.mapSize.width + viewport.leadingInset + viewport.trailingInset,
                height: viewport.mapSize.height
            ),
            top: viewport.topInset + (clearingCallout ? Self.calloutClearance : 0),
            bottom: viewport.bottomInset,
            left: isLeftToRight ? leading : trailing,
            right: isLeftToRight ? trailing : leading
        )
    }

    /// `region`, restated so it lands in the part of the map nothing is
    /// sitting on.
    ///
    /// A camera region is measured against the whole map view, and the card
    /// covers its bottom—nearly half of it at the middle detent—as the bars
    /// cover a wide map's top. So a region centered honestly puts its
    /// subject behind them, which is the one place a reader who just
    /// tapped its row will not look. Growing the span by the fraction they
    /// hide and pushing the center away by half of that leaves the subject in
    /// the middle of what is left.
    ///
    /// The span is squared to the visible part's shape first, because MapKit
    /// widens whichever axis it must to fill the view—and a shift measured
    /// against the span we asked for rather than the one we got would fall
    /// short.
    private func regionClearing(
        _ region: MKCoordinateRegion,
        _ obscuring: MapObscuring
    ) -> MKCoordinateRegion {
        let size = obscuring.size
        let visibleWidth = size.width - obscuring.left - obscuring.right
        let visibleHeight = size.height - obscuring.top - obscuring.bottom
        guard visibleWidth > 0, visibleHeight > 0 else { return region }

        // Mercator: a degree of longitude is a degree of latitude narrowed by
        // the cosine, and on screen the two axes share a scale.
        let cosLatitude = max(cos(region.center.latitude * .pi / 180), 0.01)
        var latitudeDelta = max(
            region.span.latitudeDelta,
            region.span.longitudeDelta * cosLatitude * visibleHeight / visibleWidth
        )
        latitudeDelta = min(latitudeDelta * size.height / visibleHeight, 180)
        let longitudeDelta = min(
            latitudeDelta * size.width / size.height / cosLatitude,
            360
        )
        // West of the subject by half the width covered on the left, net of
        // the right; wrapped, since that can step across the antimeridian.
        var longitude = region.center.longitude
            - longitudeDelta * (obscuring.left - obscuring.right) / (2 * size.width)
        if longitude > 180 { longitude -= 360 }
        if longitude < -180 { longitude += 360 }
        return MKCoordinateRegion(
            center: CLLocationCoordinate2D(
                latitude: min(
                    max(
                        region.center.latitude
                            - latitudeDelta * (obscuring.bottom - obscuring.top) / (2 * size.height),
                        -90
                    ),
                    90
                ),
                longitude: longitude
            ),
            span: MKCoordinateSpan(
                latitudeDelta: latitudeDelta,
                longitudeDelta: longitudeDelta
            )
        )
    }

    /// A region holding every coordinate, with room around the edges so
    /// markers are not cut off by the frame they sit in.
    ///
    /// Longitude lives on a circle, so min/max is the wrong question: nodes
    /// at 179° and −179° are two degrees apart, not 358. The arc that holds
    /// everyone is the complement of the widest empty gap between them.
    private static func region(fitting coordinates: [CLLocationCoordinate2D])
        -> MKCoordinateRegion?
    {
        guard let first = coordinates.first else { return nil }
        var minLatitude = first.latitude
        var maxLatitude = first.latitude
        for coordinate in coordinates.dropFirst() {
            minLatitude = min(minLatitude, coordinate.latitude)
            maxLatitude = max(maxLatitude, coordinate.latitude)
        }

        let longitudes = coordinates.map(\.longitude).sorted()
        var gapStart = longitudes.last!
        var gapWidth = longitudes.first! + 360 - gapStart
        for (previous, next) in zip(longitudes, longitudes.dropFirst())
        where next - previous > gapWidth {
            gapStart = previous
            gapWidth = next - previous
        }
        let arcStart = gapStart + gapWidth
        let arcWidth = 360 - gapWidth
        var centerLongitude = arcStart + arcWidth / 2
        if centerLongitude > 180 { centerLongitude -= 360 }

        return MKCoordinateRegion(
            center: CLLocationCoordinate2D(
                latitude: (minLatitude + maxLatitude) / 2,
                longitude: centerLongitude
            ),
            span: MKCoordinateSpan(
                latitudeDelta: min(max((maxLatitude - minLatitude) * 1.4, 0.01), 180),
                longitudeDelta: min(max(arcWidth * 1.4, 0.01), 360)
            )
        )
    }
}

/// A route read for one node, so a read that lands after the selection has
/// moved on is never drawn to the wrong node.
private struct LoadedRoute: Equatable {
    let peerID: Int64
    let route: PeerRoute
}

/// What the selected node's route is read again on: another node, anything
/// heard from this one, or a screen that may have changed it.
private struct RouteKey: Hashable {
    let peerID: Int64?
    let lastHeard: Date?
    let revision: Int

    init(peer: PeerSummary?, revision: Int) {
        peerID = peer?.id
        lastHeard = peer?.lastHeard
        self.revision = revision
    }
}

/// Where the map is and what it has open: its camera, its selection, the
/// page opened from it, and its pings.
///
/// Kept by the window rather than the map, which is built afresh whenever it
/// comes back into view at regular width, where the sections are not tabs,
/// and whenever the window crosses the size-class boundary.
@MainActor
@Observable
final class MapPlace {
    var camera: MapCameraPosition = .automatic
    /// The map frames itself once. After that the camera belongs to the
    /// reader: an advertisement landing mid-pan must not yank the view.
    var hasFramedNodes = false
    var selectedNodeID: MapNodeID?
    /// Each node's pings this visit, so closing and reopening Ping keeps
    /// them, as the peer page does.
    var pingHistories: [Int64: [PingRecord]] = [:]
    /// The node whose page is open: pushed where the width is compact, beside
    /// the map where it is regular. Held here rather than in the list, which
    /// is a different view in the card and the sidebar.
    var detailPeer: PeerSummary?
}

/// A header pinned over the top of a scrolling sidebar. On iOS 26 a bar, so
/// the list's scroll edge effect fades rows out under it as it does under
/// the toolbar; before that, an inset on the bar material.
private struct SidebarHeaderBar<Header: View>: ViewModifier {
    @ViewBuilder var header: Header
    func body(content: Content) -> some View {
        if #available(iOS 26, *) {
            content.safeAreaBar(edge: .top, spacing: 0) { header }
        } else {
            content.safeAreaInset(edge: .top, spacing: 0) {
                header.background(.bar)
            }
        }
    }
}
