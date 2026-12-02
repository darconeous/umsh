import Foundation
import SwiftUI

struct PeersView: View {
    @Binding var radioSnapshot: RadioSnapshot
    @Binding var conversations: [DirectConversationSummary]
    let peers: [PeerSummary]
    /// A node to push the page of, set from outside the tab: a notification
    /// about the node itself lands here rather than in a transcript it may
    /// have no use for.
    @Binding var openedPeer: PeerSummary?
    /// Whether launch bootstrap is still running. Same reason as the
    /// conversations list: the stored peers arrive after first paint, and an
    /// empty list would otherwise read as "no nodes" before any were read.
    var isLoading = false
    let inspectPeerIdentity: (String) async -> Result<MeshNodeURIPreview, MeshEngineError>
    /// Same shape Conversations uses, so an import here can open the new
    /// transcript instead of silently dropping the "Message" intent.
    let savePeer: (MeshNodeURIPreview, PeerImportDetails, Bool) async throws -> DirectConversationSummary?
    /// Hands a freshly created conversation to the app root, which switches
    /// to the Conversations tab and pushes the transcript.
    var openConversation: (DirectConversationSummary) -> Void = { _ in }
    var peerActions: PeerActions = .unavailable
    var messageActions: ChatMessageActions = .unavailable
    /// Open the Discover Peers sheet, which the app root owns and presents.
    var discoverPeers: () -> Void = {}
    /// Add Peer's contact exchange, run while the sheet shows.
    var contactExchange: ContactExchange?
    /// Add Peer's Scan Code, My Code, and Enter Address.
    var addPeerOtherWays: AddPeerOtherWays = .unavailable
    @State private var showsAddPeer = false
    @State private var pendingImport: PendingPeerImport?
    /// Add Peer's Connect Radio was tapped: the radio's page opens once the
    /// sheet is down, since the app root cannot present over it.
    @State private var opensRadioAfterAddPeer = false
    @Environment(\.openRadioDetail) private var openRadioDetail
    @AppStorage("peers.sort") private var sortOrder: PeersSortOrder = .alphabetic
    @State private var roleFilter: PeersRoleFilter = .all
    @State private var searchText = ""
    @State private var peerPendingRemoval: PeerSummary?
    @State private var failure: FailureNotice?

    /// Held until onDismiss: see PendingPeerImport.
    private func holdImport(
        _ preview: MeshNodeURIPreview,
        _ details: PeerImportDetails,
        _ startConversation: Bool
    ) async {
        pendingImport = PendingPeerImport(
            preview: preview,
            details: details,
            startConversation: startConversation
        )
        showsAddPeer = false
    }

    var body: some View {
        // One `List` at the root, with every state inside it, so the search
        // field belongs to a scroll view and hides until the list is dragged
        // down—the same reach the Conversations tab answers. Wrapped in
        // anything else it is pinned under the title with nowhere to go.
        List {
            if isSearching {
                searchResults
            } else if peers.isEmpty, isLoading {
                ContentUnavailableView {
                    ProgressView()
                        .accessibilityLabel("Loading nodes")
                } description: {
                    Text("Loading nodes…")
                }
            } else if peers.isEmpty {
                ContentUnavailableView {
                    Label("No known nodes", systemImage: "point.3.connected.trianglepath.dotted")
                } description: {
                    Text("Import a peer to get started, or listen for nodes announcing themselves nearby.")
                } actions: {
                    Button("Discover peers") { discoverPeers() }
                        .buttonStyle(.borderedProminent)
                }
            } else {
                peerSections
            }
        }
        .listStyle(.insetGrouped)
        // Rows arrive and leave because storage changed and the reload
        // published a new list, which is a plain assignment and animates
        // nothing on its own. This is what puts that assignment in an
        // animated transaction, so a confirmed removal slides the row out
        // rather than blinking it away. It has to live here rather than on
        // the destructive button: by the time the store has answered, the
        // swipe action's own transaction is long over.
        .animation(UMSHAnimation.list, value: peers)
        .navigationTitle("Peers")
        .searchable(text: $searchText, prompt: "Name, alias, address, or hint")
        .navigationDestination(item: $openedPeer) { peer in
            PeerDetailView(
                peer: peer,
                radioSnapshot: $radioSnapshot,
                conversations: $conversations,
                actions: peerActions,
                messageActions: messageActions
            )
        }
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                sortAndFilterMenu
            }
            ToolbarItem(placement: .topBarTrailing) {
                Button("Add peer", systemImage: "person.badge.plus") { showsAddPeer = true }
            }
        }
        .sheet(isPresented: $showsAddPeer, onDismiss: addPeerDismissed) {
            if let contactExchange {
                AddPeerSheet(
                    exchange: contactExchange,
                    inspectPeerIdentity: inspectPeerIdentity,
                    save: holdImport,
                    otherWays: addPeerOtherWays,
                    connectRadio: {
                        opensRadioAfterAddPeer = true
                        showsAddPeer = false
                    }
                ) { peer in
                    // Contacts crossed: the new peer's page, unsaved, with
                    // its Message and Save Peer.
                    PeerDetailView(
                        peer: peer,
                        radioSnapshot: $radioSnapshot,
                        conversations: $conversations,
                        actions: peerActions,
                        messageActions: messageActions
                    )
                    .toolbar {
                        ToolbarItem(placement: .confirmationAction) {
                            Button("Done") { showsAddPeer = false }
                        }
                    }
                }
            } else {
                NavigationStack {
                    NodeImportView(inspectPeerIdentity: inspectPeerIdentity, save: holdImport)
                }
            }
        }
        .confirmationDialog(
            peerPendingRemoval.map { Text("Remove \($0.displayName)?") } ?? Text("Remove Peer?"),
            isPresented: Binding(
                get: { peerPendingRemoval != nil },
                set: { if !$0 { peerPendingRemoval = nil } }
            ),
            titleVisibility: .visible,
            presenting: peerPendingRemoval
        ) { peer in
            if hasConversation(peer) {
                if peerActions.demoteToTransient != nil {
                    Button("Remove Peer") {
                        Task {
                            await $failure.attempt(String(localized: "Peer Not Removed", comment: "Alert title.")) {
                                try await peerActions.demoteToTransient?(peer)
                            }
                        }
                    }
                }
                if peerActions.deletePeerAndConversation != nil {
                    Button("Delete Peer and Conversation", role: .destructive) {
                        Task {
                            await $failure.attempt(String(localized: "Peer Not Deleted", comment: "Alert title.")) {
                                try await peerActions.deletePeerAndConversation?(peer)
                            }
                        }
                    }
                }
            } else if peerActions.deletePeer != nil {
                Button("Delete Peer", role: .destructive) {
                    Task {
                        await $failure.attempt(String(localized: "Peer Not Deleted", comment: "Alert title.")) {
                            try await peerActions.deletePeer?(peer)
                        }
                    }
                }
            }
            Button("Cancel", role: .cancel) {}
        } message: { peer in
            Text(hasConversation(peer)
                 ? "Removing the peer keeps its conversation and message history, and the node stays findable through search. Deleting the peer and conversation erases the message history too."
                 : "The node's record is deleted from this phone. Nothing is sent to the node.")
        }
        .failureAlert($failure)
    }

    /// The Add Peer sheet went: run its accepted import, and open the
    /// radio's page if Connect Radio sent it away.
    private func addPeerDismissed() {
        completePendingImport()
        if opensRadioAfterAddPeer {
            opensRadioAfterAddPeer = false
            openRadioDetail()
        }
    }

    /// Run the import the Add-peer sheet accepted, now that its dismissal
    /// has revealed the list the new row animates into.
    private func completePendingImport() {
        guard let pending = pendingImport else { return }
        pendingImport = nil
        Task {
            await $failure.attempt(String(localized: "Peer Not Saved", comment: "Alert title.")) {
                let conversation = try await savePeer(
                    pending.preview, pending.details, pending.startConversation
                )
                if let conversation {
                    openConversation(conversation)
                }
            }
        }
    }

    // MARK: - List

    @ViewBuilder
    private var peerSections: some View {
        let favorites = arranged(visiblePeers.filter { !$0.isUlcpDevice && $0.isFavorite })
        if !favorites.isEmpty {
            Section("Favorites") {
                ForEach(favorites) { peer in peerRow(peer) }
            }
        }
        let saved = arranged(
            visiblePeers.filter { !$0.isUlcpDevice && !$0.isFavorite }
        )
        if !saved.isEmpty {
            Section("Saved nodes") {
                ForEach(saved) { peer in peerRow(peer) }
            }
        }
        if visiblePeers.isEmpty {
            Section {
                Text("No saved nodes. Nodes heard over the air appear in search until you save them.")
                    .foregroundStyle(.secondary)
            }
        }
        // The radio's own identity is the node least often looked for.
        let radios = arranged(visiblePeers.filter(\.isUlcpDevice))
        if !radios.isEmpty {
            Section("Saved radio") {
                ForEach(radios) { peer in peerRow(peer) }
            }
        }
        Section {
            Button("Discover peers") { discoverPeers() }
        } footer: {
            Text("A live view of nodes announcing themselves, and the place to ask them to.")
        }
    }

    /// Search spans every recorded node, including the transient tier the
    /// main list hides—that is the deliberate way discovered-but-unsaved
    /// nodes stay reachable.
    @ViewBuilder
    private var searchResults: some View {
        let saved = arranged(visiblePeers.filter { matchesSearch($0) })
        if !saved.isEmpty {
            Section("Saved") {
                ForEach(saved) { peer in peerRow(peer) }
            }
        }
        let discovered = arranged(
            peers.filter { !$0.isSaved && !$0.isUlcpDevice && matchesSearch($0) }
        )
        if !discovered.isEmpty {
            Section {
                ForEach(discovered) { peer in peerRow(peer) }
            } header: {
                Text("Discovered nodes")
            } footer: {
                Text("Heard over the air but not saved. Swipe to save one, or open it for details.")
            }
        }
        if saved.isEmpty && discovered.isEmpty {
            Section {
                Text("No nodes match this search.")
                    .foregroundStyle(.secondary)
            }
        }
    }

    // MARK: - Rows

    private func peerRow(_ peer: PeerSummary) -> some View {
        NavigationLink {
            PeerDetailView(
                peer: peer,
                radioSnapshot: $radioSnapshot,
                conversations: $conversations,
                actions: peerActions,
                messageActions: messageActions
            )
        } label: {
            PeerRow(peer: peer, subtitle: peer.roleLabel, showsFavoriteStar: peer.isFavorite)
        }
        .swipeActions(edge: .leading, allowsFullSwipe: false) {
            if peer.isSaved, !peer.isUlcpDevice, peerActions.setFavorite != nil {
                Button {
                    Task {
                        await $failure.attempt(String(localized: "Not Changed", comment: "Alert title: a setting on a peer or conversation could not be changed.")) {
                            try await peerActions.setFavorite?(peer, !peer.isFavorite)
                        }
                    }
                } label: {
                    Label(
                        peer.isFavorite ? "Unfavorite" : "Favorite",
                        systemImage: peer.isFavorite ? "star.slash" : "star"
                    )
                }
                .tint(.yellow)
            }
            if !peer.isSaved, peerActions.promoteToSaved != nil {
                Button {
                    Task {
                        await $failure.attempt(String(localized: "Peer Not Saved", comment: "Alert title.")) {
                            try await peerActions.promoteToSaved?(peer)
                        }
                    }
                } label: {
                    Label("Save", systemImage: "square.and.arrow.down")
                }
                .tint(.blue)
            }
        }
        .swipeActions(edge: .trailing, allowsFullSwipe: false) {
            if isRemovable(peer) {
                // Deliberately not role: .destructive—that role makes the
                // list animate the row away on the tap, and this button only
                // asks. The row must stand still behind the confirmation
                // dialog; the role belongs to the dialog's delete buttons.
                Button {
                    peerPendingRemoval = peer
                } label: {
                    Label("Remove", systemImage: "trash")
                }
                .tint(.red)
            }
        }
    }

    /// The saved radio's release path is Forget Radio; every other row can
    /// at least be demoted, so removal is offered whenever the app root
    /// wired the closures at all.
    private func isRemovable(_ peer: PeerSummary) -> Bool {
        guard !peer.isUlcpDevice else { return false }
        if hasConversation(peer) {
            return peerActions.demoteToTransient != nil
                || peerActions.deletePeerAndConversation != nil
        }
        return peerActions.deletePeer != nil
    }

    private func hasConversation(_ peer: PeerSummary) -> Bool {
        conversations.contains {
            $0.peer.identity.canonicalAddress == peer.identity.canonicalAddress
        }
    }

    // MARK: - Sort & filter

    private var sortAndFilterMenu: some View {
        Menu {
            Picker("Sort", selection: $sortOrder) {
                ForEach(PeersSortOrder.allCases) { order in
                    Text(order.label).tag(order)
                }
            }
            .pickerStyle(.inline)
            Picker("Show", selection: $roleFilter) {
                ForEach(PeersRoleFilter.allCases) { filter in
                    Text(filter.label).tag(filter)
                }
            }
            .pickerStyle(.inline)
            Divider()
            Button("Discover Peers", systemImage: "dot.radiowaves.left.and.right") {
                discoverPeers()
            }
        } label: {
            Label(
                "Sort and filter",
                systemImage: roleFilter == .all
                    ? "line.3.horizontal.decrease.circle"
                    : "line.3.horizontal.decrease.circle.fill"
            )
        }
    }

    private var visiblePeers: [PeerSummary] {
        peers.filter { $0.isSaved || $0.isUlcpDevice }
    }

    private var isSearching: Bool {
        !searchText.trimmingCharacters(in: .whitespaces).isEmpty
    }

    /// Filter then sort one section's rows.
    private func arranged(_ peers: [PeerSummary]) -> [PeerSummary] {
        let filtered = peers.filter { passesRoleFilter($0) }
        switch sortOrder {
        case .alphabetic:
            return filtered.sorted {
                let comparison = $0.displayName.localizedCaseInsensitiveCompare($1.displayName)
                if comparison != .orderedSame { return comparison == .orderedAscending }
                return $0.id < $1.id
            }
        case .recentlyHeard:
            return filtered.sorted {
                switch ($0.lastHeard, $1.lastHeard) {
                case let (first?, second?) where first != second: return first > second
                case (.some, .none): return true
                case (.none, .some): return false
                default: return $0.id < $1.id
                }
            }
        case .latestMessage:
            let latest = latestMessageByAddress
            return filtered.sorted {
                let first = latest[$0.identity.canonicalAddress] ?? 0
                let second = latest[$1.identity.canonicalAddress] ?? 0
                if first != second { return first > second }
                return $0.id < $1.id
            }
        }
    }

    private var latestMessageByAddress: [String: Int64] {
        var latest: [String: Int64] = [:]
        for conversation in conversations {
            // The summary's last message is the newest by construction: the
            // transcript is stored and read in ascending time order.
            guard let newest = conversation.lastMessage?.createdAtMilliseconds else { continue }
            latest[conversation.peer.identity.canonicalAddress] = newest
        }
        return latest
    }

    private func passesRoleFilter(_ peer: PeerSummary) -> Bool {
        // The saved radio anchors the list whatever the filter says.
        if peer.isUlcpDevice { return true }
        switch roleFilter {
        case .all:
            return true
        case .peopleAndText:
            return peer.role == .chat || hasConversation(peer)
        case .sensors:
            return peer.role == .sensor || peer.role == .tracker
        case .repeatersAndBridges:
            return peer.isLikelyRepeater
        }
    }

    private func matchesSearch(_ peer: PeerSummary) -> Bool {
        peer.matches(searchQuery: searchText)
    }
}

private enum PeersSortOrder: String, CaseIterable, Identifiable {
    case alphabetic
    case recentlyHeard
    case latestMessage

    var id: Self { self }

    var label: String {
        switch self {
        case .alphabetic: "Alphabetical"
        case .recentlyHeard: "Recently heard"
        case .latestMessage: "Latest message"
        }
    }
}

private enum PeersRoleFilter: String, CaseIterable, Identifiable {
    case all
    case peopleAndText
    case sensors
    case repeatersAndBridges

    var id: Self { self }

    var label: String {
        switch self {
        case .all: "All"
        case .peopleAndText: "People & text"
        case .sensors: "Sensors"
        case .repeatersAndBridges: "Repeaters & bridges"
        }
    }
}
