import SwiftUI

/// Choose nodes to add to some list: any list that is made of nodes.
///
/// The caller says what the list is called, which nodes it already holds,
/// and what to do with the ones chosen. This sheet knows nothing else about
/// it, so anything that takes nodes can present it. It offers the nodes this
/// phone has saved, finds the rest by search, and takes a node this phone
/// has never heard of by its address or code. Choosing one saves nothing on
/// this phone.
struct NodePickerSheet: View {
    let title: LocalizedStringResource
    /// Every node this phone has a record of, saved or not.
    let peers: [PeerSummary]
    /// Addresses of the nodes the list already holds, shown as added.
    var alreadyChosen: Set<String> = []
    /// Addresses never offered, such as the node the list belongs to.
    var excluded: Set<String> = []
    /// The most nodes the list can hold, counting `alreadyChosen`.
    var limit: Int?
    /// The filter to open on, unless it would show nothing.
    var startingFilter = NodePickerFilter.all
    /// Takes the chosen nodes, in the order they were chosen. Never empty.
    let add: ([PeerSummary]) -> Void

    @Environment(\.dismiss) private var dismiss
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @AppStorage("nodePicker.sort") private var sort = NodePickerSort.alphabetical
    @State private var filter = NodePickerFilter.all
    @State private var query = ""
    /// `nil` until the sheet appears and settles on a filter.
    @State private var listing: NodePickerListing?
    @State private var picks: [PeerSummary] = []
    @State private var showsScanner = false
    @FocusState private var searchIsFocused: Bool

    var body: some View {
        NavigationStack {
            List {
                if let listing { sections(listing) }
            }
            .listStyle(.insetGrouped)
            .scrollDismissesKeyboard(.immediately)
            .safeAreaInset(edge: .top, spacing: 0) { controls }
            .navigationTitle(Text(title))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { toolbar }
        }
        .interactiveDismissDisabled(!picks.isEmpty)
        .onAppear {
            // Back from the scanner, the sheet appears a second time.
            guard listing == nil else { return }
            var opening = request
            opening.filter = startingFilter
            if NodePickerListing(opening).isEmpty { opening.filter = .all }
            filter = opening.filter
            listing = NodePickerListing(opening)
        }
        // Filtered and sorted only when something it depends on changes, not
        // on every pick. Nodes heard meanwhile slide in; what the person did
        // to the list shows at once.
        .onChange(of: request) { previous, request in
            var withNewPeers = previous
            withNewPeers.peers = request.peers
            withAnimation(withNewPeers == request ? UMSHAnimation.list : nil) {
                listing = NodePickerListing(request)
            }
        }
        // A node can join the list while this is open, such as this phone.
        .onChange(of: alreadyChosen) { _, held in
            picks.removeAll { held.contains($0.identity.canonicalAddress) }
        }
        .fullScreenCover(isPresented: $showsScanner) {
            CodeScannerView(
                refusal: LocalizedStringResource("Not a node code", comment: "Scanner pill: the code in view is not a node's."),
                accepts: { if case .node = $0 { true } else { false } }
            ) { code in
                if case let .node(link, _) = code { query = link }
                showsScanner = false
            }
        }
        .presentationSizing(.form)
    }

    private var request: NodePickerListing.Request {
        NodePickerListing.Request(peers: peers, excluded: excluded, query: query, filter: filter, sort: sort)
    }

    // MARK: - Choosing

    /// How many nodes the list would hold with the picks added.
    private var count: Int {
        alreadyChosen.union(picks.map(\.identity.canonicalAddress)).count
    }

    private var isFull: Bool { limit.map { count >= $0 } ?? false }
    private var isOverfull: Bool { limit.map { count > $0 } ?? false }

    private func isPicked(_ peer: PeerSummary) -> Bool {
        picks.contains { $0.identity == peer.identity }
    }

    private func toggle(_ peer: PeerSummary) {
        withAnimation(UMSHAnimation.accessory) {
            if isPicked(peer) {
                picks.removeAll { $0.identity == peer.identity }
            } else if !isFull {
                picks.append(peer)
            }
        }
    }

    // MARK: - Toolbar

    @ToolbarContentBuilder
    private var toolbar: some ToolbarContent {
        ToolbarItem(placement: .cancellationAction) {
            Button("Cancel") { dismiss() }
        }
        ToolbarItem(placement: .principal) {
            VStack(spacing: 0) {
                Text(title).font(.headline)
                if let limit {
                    Text("\(count) of \(limit)", comment: "How many nodes a list holds, then the most it can.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .monospacedDigit()
                        .accessibilityIdentifier("nodePicker.count")
                }
            }
            .accessibilityElement(children: .combine)
        }
        ToolbarItem(placement: .confirmationAction) {
            Button {
                add(picks)
                dismiss()
            } label: {
                if picks.isEmpty {
                    Text("Add")
                } else {
                    Text("Add \(picks.count)", comment: "Button: add the chosen nodes. The placeholder is how many are chosen.")
                }
            }
            .disabled(picks.isEmpty || isOverfull)
            .accessibilityIdentifier("nodePicker.add")
        }
    }

    // MARK: - Search, picks, and filters

    private var controls: some View {
        VStack(spacing: 10) {
            searchField
                .padding(.horizontal)
            if !picks.isEmpty { pickStrip }
            filterBar
        }
        .padding(.vertical, 8)
        .background(.bar)
    }

    /// A field of its own rather than `searchable`, which has no room for
    /// the scan button and hides the Add button while it is in use.
    private var searchField: some View {
        HStack(spacing: 8) {
            Image(systemName: "magnifyingglass")
                .foregroundStyle(.secondary)
                .accessibilityHidden(true)
            TextField(
                String(localized: "Name, alias, address, or hint"),
                text: $query
            )
            .textInputAutocapitalization(.never)
            .autocorrectionDisabled()
            .submitLabel(.search)
            .focused($searchIsFocused)
            .accessibilityIdentifier("nodePicker.search")
            if !query.isEmpty {
                Button {
                    query = ""
                } label: {
                    Image(systemName: "xmark.circle.fill")
                        .foregroundStyle(.secondary)
                }
                .accessibilityLabel(Text("Clear", comment: "Button: empty the text field."))
            }
            Button {
                searchIsFocused = false
                showsScanner = true
            } label: {
                Image(systemName: "qrcode.viewfinder")
                    .foregroundStyle(.tint)
            }
            .accessibilityLabel(Text("Scan Code", comment: "Button: scan a node's QR code."))
            .accessibilityIdentifier("nodePicker.scan")
        }
        .buttonStyle(.plain)
        .padding(.horizontal, 10)
        .padding(.vertical, 9)
        .background(Color(uiColor: .tertiarySystemFill), in: RoundedRectangle(cornerRadius: 10))
    }

    /// The nodes chosen so far, whatever the search and filter show. A tap
    /// drops one.
    private var pickStrip: some View {
        ScrollViewReader { proxy in
            ScrollView(.horizontal) {
                HStack(alignment: .top, spacing: 4) {
                    ForEach(picks, id: \.identity.canonicalAddress) { peer in
                        pickButton(peer)
                            .id(peer.identity.canonicalAddress)
                            .transition(.scale.combined(with: .opacity))
                    }
                }
                .padding(.horizontal)
            }
            .scrollIndicators(.hidden)
            .onChange(of: picks.last?.identity.canonicalAddress) { _, last in
                guard let last else { return }
                withAnimation(UMSHAnimation.accessory) { proxy.scrollTo(last, anchor: .trailing) }
            }
        }
    }

    private func pickButton(_ peer: PeerSummary) -> some View {
        Button {
            toggle(peer)
        } label: {
            VStack(spacing: 4) {
                PeerAvatar(peer: peer, diameter: 40)
                    .overlay(alignment: .topTrailing) {
                        Image(systemName: "xmark.circle.fill")
                            .font(.footnote)
                            .symbolRenderingMode(.palette)
                            .foregroundStyle(.white, .gray)
                            .offset(x: 5, y: -3)
                    }
                Text(verbatim: peer.listName)
                    .font(.caption2)
                    .lineLimit(1)
                    .frame(maxWidth: dynamicTypeSize.isAccessibilitySize ? 120 : 64)
            }
            .padding(.top, 3)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityElement(children: .ignore)
        .accessibilityAddTraits(.isButton)
        .accessibilityLabel(
            peer.isUnknown
                ? Text("Remove unknown node \(peer.identity.hint.text)", comment: "Accessibility label: drop a chosen node nobody has named from the choice. The placeholder is the start of its address, such as 7Nf*.")
                : Text("Remove \(peer.listName)", comment: "Accessibility label: drop a chosen node from the choice. The placeholder is its name.")
        )
        .accessibilityIdentifier("nodePicker.pick")
    }

    private var filterBar: some View {
        HStack(spacing: 0) {
            ScrollView(.horizontal) {
                HStack(spacing: 8) {
                    ForEach(NodePickerFilter.allCases) { choice in
                        filterChip(choice)
                    }
                }
                .padding(.horizontal)
            }
            .scrollIndicators(.hidden)
            Menu {
                Picker("Sort", selection: $sort) {
                    ForEach(NodePickerSort.allCases) { order in
                        Text(order.label).tag(order)
                    }
                }
            } label: {
                Label("Sort", systemImage: "arrow.up.arrow.down")
                    .labelStyle(.iconOnly)
                    .padding(.horizontal)
                    .padding(.vertical, 6)
                    .contentShape(Rectangle())
            }
            .accessibilityIdentifier("nodePicker.sort")
        }
    }

    private func filterChip(_ choice: NodePickerFilter) -> some View {
        let isOn = filter == choice
        return Button {
            filter = choice
        } label: {
            Text(choice.label)
                .font(.subheadline.weight(isOn ? .semibold : .regular))
                .foregroundStyle(isOn ? AnyShapeStyle(.white) : AnyShapeStyle(.primary))
                .padding(.horizontal, 14)
                .padding(.vertical, 6)
                .background(
                    isOn ? AnyShapeStyle(.tint) : AnyShapeStyle(Color(uiColor: .tertiarySystemFill)),
                    in: Capsule()
                )
                .contentShape(Capsule())
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(isOn ? .isSelected : [])
        .accessibilityIdentifier("nodePicker.filter.\(choice.rawValue)")
    }

    // MARK: - Rows

    @ViewBuilder
    private func sections(_ listing: NodePickerListing) -> some View {
        section(Text("Favorites"), listing.favorites)
        section(
            request.isSearching
                ? Text("Saved", comment: "Section header in a search for nodes: the ones saved on this phone.")
                : Text("Saved nodes"),
            listing.saved
        )
        section(Text("Discovered nodes"), listing.discovered)
        section(
            Text("New node", comment: "Section header: the node an address or code names, which this phone has never heard of."),
            listing.unrecorded.map { [$0] } ?? []
        )
        if listing.isEmpty { emptySection(isHiddenByFilter: listing.isHiddenByFilter) }
    }

    @ViewBuilder
    private func section(_ header: Text, _ peers: [PeerSummary]) -> some View {
        if !peers.isEmpty {
            Section {
                ForEach(peers, id: \.identity.canonicalAddress) { peer in row(peer) }
            } header: {
                header
            }
        }
    }

    private func row(_ peer: PeerSummary) -> some View {
        let isAdded = alreadyChosen.contains(peer.identity.canonicalAddress)
        let isPicked = isPicked(peer)
        let isOutOfRoom = isFull && !isPicked && !isAdded
        return Button {
            toggle(peer)
        } label: {
            HStack(spacing: IdentityPresentation.rowSpacing) {
                Image(systemName: isAdded || isPicked ? "checkmark.circle.fill" : "circle")
                    .font(.title3)
                    .foregroundStyle(isPicked && !isAdded ? AnyShapeStyle(.tint) : AnyShapeStyle(.tertiary))
                    .accessibilityHidden(true)
                PeerRow(
                    hint: peer.identity.hint,
                    shape: peer.avatarShape,
                    title: peer.listName,
                    subtitle: peer.roleAndLastHeard,
                    size: .compact,
                    showsFavoriteStar: peer.isFavorite,
                    trailing: {
                        if isAdded {
                            Text("Added", comment: "A node the list already holds.")
                        }
                    }
                )
            }
            .contentShape(Rectangle())
            .opacity(isOutOfRoom ? 0.4 : 1)
        }
        .buttonStyle(.plain)
        .disabled(isAdded || isOutOfRoom)
        .accessibilityAddTraits(isPicked ? .isSelected : [])
        .accessibilityIdentifier("nodePicker.row")
    }

    private func emptySection(isHiddenByFilter: Bool) -> some View {
        Section {
            if !request.isSearching, !isHiddenByFilter {
                Text("No saved nodes", comment: "Node picker: this phone has no saved nodes to choose from.")
                    .foregroundStyle(.secondary)
            } else {
                Text("No matches", comment: "Node picker: no node matches the search and filter.")
                    .foregroundStyle(.secondary)
                if isHiddenByFilter {
                    Button {
                        filter = .all
                    } label: {
                        Text("Show All", comment: "Button: list every matching node, whatever kind it is.")
                    }
                }
            }
        }
    }
}
