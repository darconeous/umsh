import SwiftUI
import UIKit
import UMSHMobileCore

struct ConversationsView: View {
    /// Both kinds of conversation, already ordered by the app root. Direct
    /// chats and group chats live in one list: a group with newer
    /// traffic belongs above a quiet direct chat, not in a section of its own.
    let items: [ConversationListItem]
    @Binding var conversations: [DirectConversationSummary]
    let groups: [GroupSummary]
    /// Every saved peer, for naming group members. Wider than
    /// `conversations`: a member can be a peer this phone knows without a
    /// direct chat ever having been opened.
    var peers: [PeerSummary] = []
    let radioSnapshot: RadioSnapshot
    /// Whether launch bootstrap is still running, so the list can say it is
    /// still reading rather than claim there is nothing to read. The stored
    /// conversations arrive well after first paint—identity, then store—
    /// and an empty list is otherwise indistinguishable from a loaded one.
    var isLoading = false
    let inspectPeerIdentity: (String) async -> Result<MeshNodeURIPreview, MeshEngineError>
    let savePeer: (MeshNodeURIPreview, PeerImportDetails, Bool) async throws -> DirectConversationSummary?
    var messageActions: ChatMessageActions = .unavailable
    var deleteConversation: (DirectConversationSummary) async throws -> Void = { _ in }
    var peerActions: PeerActions = .unavailable
    var groupActions: GroupConversationActions = .unavailable
    /// Group management, for joining one from here and for the group
    /// sheet an open group conversation leads to.
    var groupManagementActions: GroupActions = .unavailable
    /// What senders the user has not accepted sent, kept out of the list
    /// and its unread counts behind one row.
    var requests: [MobileAppMessageRequestRecord] = []
    var requestActions: MessageRequestActions = .unavailable
    /// Owned by the app root so a notification can open it.
    @Binding var showsRequests: Bool
    // Owned by the app root so URL-scheme imports can open a transcript
    // directly from outside this view.
    @Binding var openedConversation: DirectConversationSummary?
    @Binding var openedGroupConversation: GroupConversationSummary?

    /// One presentation state for both sheets: two `.sheet(isPresented:)`
    /// modifiers on the same view fight, and only the last one presents.
    @State private var presentedSheet: NewConversationSheet?
    @State private var conversationPendingDeletion: DirectConversationSummary?
    @State private var groupConversationPendingDeletion: GroupConversationSummary?
    @State private var searchText = ""
    @State private var failure: FailureNotice?

    var body: some View {
        List {
            if isSearching {
                searchResults
            } else if items.isEmpty, requests.isEmpty, isLoading {
                ContentUnavailableView {
                    ProgressView()
                        .accessibilityLabel("Loading conversations")
                } description: {
                    Text("Loading conversations…")
                }
            } else if items.isEmpty, requests.isEmpty {
                ContentUnavailableView {
                    Label("No conversations", systemImage: "bubble.left.and.bubble.right")
                } description: {
                    Text("Start a conversation with a peer, or open one in a group you have joined.")
                } actions: {
                    Button("New Message…") { presentedSheet = .peerImport }
                        .buttonStyle(.borderedProminent)
                    Button("New Group Chat…") { presentedSheet = .groupChooser }
                }
            } else {
                if !requests.isEmpty {
                    Button {
                        showsRequests = true
                    } label: {
                        HStack {
                            Label("Requests", systemImage: "tray")
                            Spacer()
                            Text(requests.count, format: .number)
                                .foregroundStyle(.secondary)
                            Image(systemName: "chevron.forward")
                                .font(.footnote.weight(.semibold))
                                .foregroundStyle(.tertiary)
                        }
                        .contentShape(Rectangle())
                    }
                    .foregroundStyle(.primary)
                    .accessibilityIdentifier("chats.requests")
                }
                // No section header: the tab already says what this list is,
                // and splitting by kind would break the ordering rule.
                ForEach(items) { item in
                    NavigationLink(value: item.id) {
                        ConversationRow(item: item)
                    }
                    .swipeActions(edge: .trailing) {
                        // Not role: .destructive—that role animates the row
                        // away on the tap, and this button only asks. The row
                        // must stand still behind the confirmation dialog.
                        Button("Delete", systemImage: "trash") {
                            switch item {
                            case let .direct(conversation):
                                conversationPendingDeletion = conversation
                            case let .group(conversation):
                                groupConversationPendingDeletion = conversation
                            }
                        }
                        .tint(.red)
                    }
                }
            }
        }
        // See the note in PeersView. Keyed on the identities alone, not the
        // whole items array: a conversation's summary changes on every
        // message, delivery receipt and draft keystroke, and animating the
        // list for those would put the rows in motion while the user types.
        // What is worth animating is a row arriving or leaving.
        .animation(UMSHAnimation.list, value: items.map(\.id))
        .navigationTitle("Chats")
        // Hidden until the list is dragged down, which is where a reader
        // looking for someone reaches for it. Conversations, peers, and joined
        // groups—not messages: finding a message is a separate feature,
        // and this one is about reaching somewhere, whether or not a
        // conversation there exists yet.
        .searchable(text: $searchText, prompt: "Name, alias, address, or hint")
        .navigationDestination(for: String.self) { itemID in
            if let conversation = binding(for: itemID) {
                ConversationThreadView(
                    conversation: conversation,
                    radioSnapshot: radioSnapshot,
                    messageActions: messageActions,
                    peerActions: peerActions,
                    groupActions: groupActions,
                    groupManagementActions: groupManagementActions,
                    conversations: $conversations,
                    peers: peers,
                    unreadElsewhere: unreadCount(excluding: itemID)
                )
            }
        }
        .navigationDestination(item: $openedConversation) { conversation in
            if let conversation = binding(for: "direct:\(conversation.id)") {
                ConversationThreadView(
                    conversation: conversation,
                    radioSnapshot: radioSnapshot,
                    messageActions: messageActions,
                    peerActions: peerActions,
                    groupActions: groupActions,
                    groupManagementActions: groupManagementActions,
                    conversations: $conversations,
                    peers: peers,
                    unreadElsewhere: unreadCount(excluding: "direct:\(conversation.id)")
                )
            }
        }
        .navigationDestination(item: $openedGroupConversation) { conversation in
            if let conversation = binding(for: "group:\(conversation.id)") {
                ConversationThreadView(
                    conversation: conversation,
                    radioSnapshot: radioSnapshot,
                    messageActions: messageActions,
                    peerActions: peerActions,
                    groupActions: groupActions,
                    groupManagementActions: groupManagementActions,
                    conversations: $conversations,
                    peers: peers,
                    unreadElsewhere: unreadCount(excluding: "group:\(conversation.id)")
                )
            }
        }
        .navigationDestination(isPresented: $showsRequests) {
            RequestsView(
                requests: requests,
                actions: requestActions,
                openConversation: { conversation in
                    showsRequests = false
                    openedConversation = conversation
                }
            )
        }
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Menu {
                    Button("New Message…") { presentedSheet = .peerImport }
                    Button("New Group Chat…") { presentedSheet = .groupChooser }
                } label: {
                    Label("New", systemImage: "square.and.pencil")
                }
            }
        }
        .confirmationDialog(
            "Delete This Conversation?",
            isPresented: Binding(
                get: { conversationPendingDeletion != nil },
                set: { if !$0 { conversationPendingDeletion = nil } }
            ),
            titleVisibility: .visible
        ) {
            Button("Delete Conversation", role: .destructive) {
                if let conversation = conversationPendingDeletion {
                    conversationPendingDeletion = nil
                    Task {
                        await $failure.attempt(Self.notDeletedTitle) { try await deleteConversation(conversation) }
                    }
                }
            }
        } message: {
            Text("The message history on this phone is removed. The peer keeps their copy.")
        }
        .confirmationDialog(
            groupConversationPendingDeletion.map { "Leave “\($0.group.title)” Chat?" } ?? "",
            isPresented: Binding(
                get: { groupConversationPendingDeletion != nil },
                set: { if !$0 { groupConversationPendingDeletion = nil } }
            ),
            titleVisibility: .visible
        ) {
            Button("Leave Conversation", role: .destructive) {
                if let conversation = groupConversationPendingDeletion {
                    groupConversationPendingDeletion = nil
                    Task {
                        await $failure.attempt(Self.notDeletedTitle) { try await groupActions.delete(conversation) }
                    }
                }
            }
        } message: {
            Text("The messages on this phone are removed. You stay in the group, and a new message opens this conversation again.")
        }
        .sheet(item: $presentedSheet) { sheet in
            NavigationStack {
                switch sheet {
                case .peerImport:
                    NodeImportView(
                        inspectPeerIdentity: inspectPeerIdentity,
                        save: { preview, details, startConversation in
                            // A failure throws back to the sheet, which
                            // stays up and says why.
                            let conversation = try await savePeer(preview, details, startConversation)
                            presentedSheet = nil
                            if startConversation {
                                openedConversation = conversation
                            }
                        }
                    )
                case .groupChooser:
                    GroupChatChooserView(
                        groups: groupsWithoutConversation,
                        actions: groupManagementActions,
                        // A failure throws back to the chooser, which stays
                        // up and says why.
                        start: { group in
                            let conversation = try await groupActions.start(group)
                            presentedSheet = nil
                            openedGroupConversation = conversation
                        },
                        openJoined: { address in
                            let conversation = try await groupActions.conversation(address)
                            presentedSheet = nil
                            openedGroupConversation = conversation
                        }
                    )
                }
            }
        }
        .failureAlert($failure)
    }

    private static var notDeletedTitle: String {
        String(localized: "Conversation Not Deleted", comment: "Alert title.")
    }

    private var isSearching: Bool {
        !searchText.trimmingCharacters(in: .whitespaces).isEmpty
    }

    /// What the query finds, in the order it is most likely wanted:
    /// conversations that already exist, then the peers and groups one could
    /// be started with.
    ///
    /// Somewhere the user already talks is almost always what they were
    /// reaching for, so those rows come first and look exactly as they do in
    /// the list proper. Everything below them is an offer to start something,
    /// which is the part the list itself cannot help with.
    ///
    /// Peer results span the transient tier the Peers list hides: a node heard
    /// over the air is reachable, so it is findable. The phone's own companion
    /// radio is left out; it is hardware, not a correspondent.
    @ViewBuilder
    private var searchResults: some View {
        let existing = items.filter { matchesSearch($0) }
        let startablePeers = peers
            .filter { peer in
                !peer.isUlcpDevice
                    && peer.matches(searchQuery: searchText)
                    && existingConversation(with: peer) == nil
            }
            .sorted {
                let comparison = $0.displayName.localizedCaseInsensitiveCompare($1.displayName)
                if comparison != .orderedSame { return comparison == .orderedAscending }
                return $0.id < $1.id
            }
        let startableGroups = groupsWithoutConversation
            .filter { $0.matches(searchQuery: searchText) }
            .sorted { $0.title.localizedCaseInsensitiveCompare($1.title) == .orderedAscending }
        let savedPeers = startablePeers.filter(\.isSaved)
        let discoveredPeers = startablePeers.filter { !$0.isSaved }

        if existing.isEmpty && startablePeers.isEmpty && startableGroups.isEmpty {
            Section {
                Text("Nothing matches this search.")
                    .foregroundStyle(.secondary)
            }
        }
        if !existing.isEmpty {
            // Ordered as the list orders itself: most recent activity first.
            Section("Chats") {
                ForEach(existing) { item in
                    NavigationLink(value: item.id) {
                        ConversationRow(item: item)
                    }
                }
            }
        }
        if !savedPeers.isEmpty {
            Section("Peers") {
                ForEach(savedPeers) { peer in peerSearchRow(peer) }
            }
        }
        if !startableGroups.isEmpty {
            Section {
                ForEach(startableGroups) { group in groupSearchRow(group) }
            } header: {
                Text("Groups")
            } footer: {
                Text("Joined, with no conversation open yet.")
            }
        }
        if !discoveredPeers.isEmpty {
            Section {
                ForEach(discoveredPeers) { peer in peerSearchRow(peer) }
            } header: {
                Text("Discovered nodes")
            } footer: {
                Text("Heard over the air but not saved. Opening a conversation with one works the same way.")
            }
        }
    }

    private func matchesSearch(_ item: ConversationListItem) -> Bool {
        switch item {
        case let .direct(conversation): conversation.peer.matches(searchQuery: searchText)
        case let .group(conversation): conversation.group.matches(searchQuery: searchText)
        }
    }

    private func peerSearchRow(_ peer: PeerSummary) -> some View {
        searchRow {
            Task { await openConversation(with: peer) }
        } label: {
            PeerRow(peer: peer, subtitle: peer.roleLabel, showsFavoriteStar: peer.isFavorite)
        }
    }

    private func groupSearchRow(_ group: GroupSummary) -> some View {
        searchRow {
            Task { await openConversation(in: group) }
        } label: {
            GroupIdentityRow(group: group) {
                Text("\(group.kindLabel) · \(group.groupHintHex)")
            }
        }
    }

    private func searchRow<Label: View>(
        action: @escaping () -> Void,
        @ViewBuilder label: () -> Label
    ) -> some View {
        Button(action: action) {
            label()
                // A plain button is only as tappable as its label is wide,
                // which for a name and a subtitle is nowhere near the row.
                // Rows are tapped anywhere along them.
                .frame(maxWidth: .infinity, alignment: .leading)
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    /// Open the conversation with a searched-for node, creating it when this
    /// is the first time. Creating is what makes the search useful, so it is
    /// not a separate confirmed step.
    private func openConversation(with peer: PeerSummary) async {
        var conversation = existingConversation(with: peer)
        if conversation == nil, let startConversation = peerActions.startConversation {
            do {
                conversation = try await startConversation(peer)
            } catch {
                failure = FailureNotice(
                    String(localized: "Conversation Unavailable", comment: "Alert title."),
                    error
                )
            }
        }
        guard let conversation else { return }
        searchText = ""
        openedConversation = conversation
    }

    /// The same for a joined group. Searching one out is a request to talk
    /// in it, so the group chat is created the way joining through the compose
    /// menu creates one.
    private func openConversation(in group: GroupSummary) async {
        do {
            let conversation = try await groupActions.start(group)
            searchText = ""
            openedGroupConversation = conversation
        } catch {
            failure = FailureNotice(
                String(localized: "Conversation Unavailable", comment: "Alert title."),
                error
            )
        }
    }

    private func existingConversation(with peer: PeerSummary) -> DirectConversationSummary? {
        conversations.first {
            $0.peer.identity.canonicalAddress == peer.identity.canonicalAddress
        }
    }

    /// Joined groups the user has no conversation in yet. Joining a group
    /// does not start a chat, so these are the ones there is something to
    /// offer for.
    private var groupsWithoutConversation: [GroupSummary] {
        let existing = Set(items.compactMap { item -> UUID? in
            if case let .group(conversation) = item { return conversation.group.id }
            return nil
        })
        return groups.filter { $0.joinedPhone && !existing.contains($0.id) }
    }

    /// What is waiting everywhere but here, for the pill on an open
    /// transcript's back button. The one being read is excluded because
    /// opening it is what marks it read, and a count that includes it would
    /// tick down under the reader.
    private func unreadCount(excluding itemID: String) -> Int {
        items.reduce(0) { total, item in
            item.id == itemID ? total : total + item.unreadCount
        }
    }

    private func binding(for itemID: String) -> Binding<ConversationListItem>? {
        guard let fallback = items.first(where: { $0.id == itemID }) else { return nil }
        return Binding(
            get: { items.first(where: { $0.id == itemID }) ?? fallback },
            set: { updated in
                // The list is derived state owned by the app root; a thread
                // view's local edit is republished by the reload that follows
                // the write it came from.
                guard case let .direct(conversation) = updated,
                      let index = conversations.firstIndex(where: { $0.id == conversation.id })
                else { return }
                conversations[index] = conversation
            }
        )
    }
}

/// Which way into a new conversation the user chose.
private enum NewConversationSheet: String, Identifiable {
    case peerImport
    case groupChooser

    var id: String { rawValue }
}

private struct ConversationRow: View {
    let item: ConversationListItem
    @Environment(\.ownChatName) private var ownChatName

    var body: some View {
        HStack(spacing: 12) {
            switch item {
            case let .direct(conversation):
                PeerAvatar(peer: conversation.peer)
            case let .group(conversation):
                GroupAvatar(group: conversation.group, size: 40)
            }
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text(item.title)
                        .fontWeight(item.unreadCount > 0 ? .semibold : .regular)
                    if isMuted {
                        Image(systemName: "bell.slash")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                            .accessibilityLabel("Notifications off")
                    }
                    Spacer()
                    if let sentAt {
                        AgeText(since: sentAt, style: .compact)
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                    if item.unreadCount > 0 {
                        Circle()
                            .fill(Color.accentColor)
                            .frame(width: 9, height: 9)
                            .accessibilityLabel("\(item.unreadCount) unread")
                    }
                }
                Text(preview)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
        }
    }

    private var isMuted: Bool {
        switch item {
        case let .group(conversation): !conversation.group.notificationsEnabled
        case let .direct(conversation): !conversation.notificationsEnabled
        }
    }

    /// When the last message was written. Each row keeps its own age
    /// current, so the list needs no timer of its own.
    private var sentAt: Date? {
        guard let last = item.lastMessage, last.createdAtMilliseconds > 0 else { return nil }
        return Date(timeIntervalSince1970: Double(last.createdAtMilliseconds) / 1000)
    }

    private var preview: String {
        if !item.draftText.isEmpty {
            return "Draft: \(item.draftText)"
        }
        guard let last = item.lastMessage else { return "No messages yet" }
        if last.isDeleted { return "Message deleted" }
        var sender: String?
        if case .group = item, !last.isOutbound {
            sender = last.senderAddress.map { String($0.prefix(6)) }
                ?? last.senderHintLabel
                ?? "Unknown"
        }
        if last.isStatus {
            let name = last.isOutbound ? ownChatName : sender ?? item.title
            return statusLine(name: name, body: last.body)
        }
        if last.isOutbound { return "You: \(last.body)" }
        // In a group the body alone does not say who is talking.
        if let sender { return "\(sender): \(last.body)" }
        return last.body
    }
}

/// Reports which conversation transcript is on screen, so notification
/// presentation can suppress banners for messages the user is already
/// looking at. Injected from the app root; the transcript view reports its
/// own visibility so every navigation path (conversation list, network
/// peer sheet, programmatic opens) is covered.
struct VisibleConversationReporter: Sendable {
    var appeared: @Sendable (String) -> Void = { _ in }
    var disappeared: @Sendable (String) -> Void = { _ in }
}

extension EnvironmentValues {
    @Entry var visibleConversationReporter = VisibleConversationReporter()
    /// What status text of mine opens with: the name I go by, or "You" while
    /// I have none.
    @Entry var ownChatName = String(localized: "You")
    /// The addresses of the direct conversations whose next message goes
    /// under a session with forward secrecy.
    @Entry var forwardSecretConversations: Set<String> = []
    /// Words added to drafts from outside a composer, newest last.
    @Entry var draftAdditions: [DraftAddition] = []
    /// Reads a bounded slice of whichever transcript is open. In the
    /// environment rather than passed down, because a transcript is reached
    /// from several places—the conversations list, a peer's profile, a
    /// notification tap—and none of the views in between have any use for it.
    @Entry var transcriptLoader = TranscriptLoader.unavailable
    /// Opens the radio sheet from wherever a view found the radio to be what
    /// was missing. In the environment for the same reason as the loader: the
    /// sheet belongs to the app root, and none of the views between it and a
    /// composer that has nothing to send with has any use for it.
    @Entry var openRadioDetail: @MainActor () -> Void = {}
}
