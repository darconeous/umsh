import SwiftUI
import UMSHMobileCore

/// What arrived from senders the user has not accepted, kept apart from
/// the conversations until the user accepts or deletes it.
struct RequestsView: View {
    let requests: [MessageRequestSummary]
    let actions: MessageRequestActions
    /// Open the conversation an accepted request became.
    let openConversation: (DirectConversationSummary) -> Void

    @State private var deletingAll = false
    @State private var pendingDeletion: MobileAppMessageRequestRecord?
    @State private var failure: FailureNotice?

    var body: some View {
        List {
            if requests.isEmpty {
                ContentUnavailableView(
                    "No Requests",
                    systemImage: "tray",
                    description: Text("Messages from people you haven't accepted appear here.")
                )
            } else {
                ForEach(requests.map(\.record), id: \.conversationAddress) { request in
                    NavigationLink {
                        RequestThreadView(
                            address: request.conversationAddress,
                            requests: requests,
                            actions: actions,
                            openConversation: openConversation
                        )
                    } label: {
                        RequestRow(request: request)
                    }
                    .swipeActions(edge: .trailing) {
                        // Not role: .destructive, which animates the row away
                        // before the confirmation answers.
                        Button("Delete", systemImage: "trash") {
                            pendingDeletion = request
                        }
                        .tint(.red)
                        if !request.viaGroup {
                            Button("Accept", systemImage: "checkmark") {
                                Task { await accept(request) }
                            }
                            .tint(.accentColor)
                        }
                    }
                }
            }
        }
        .animation(UMSHAnimation.list, value: requests.map(\.record.conversationAddress))
        .navigationTitle("Requests")
        .toolbar {
            if !requests.isEmpty {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Delete All", role: .destructive) { deletingAll = true }
                }
            }
        }
        .confirmationDialog(
            "Delete All Requests?",
            isPresented: $deletingAll,
            titleVisibility: .visible
        ) {
            Button("Delete All", role: .destructive) {
                Task {
                    await $failure.attempt(Self.notDeletedTitle) { try await actions.deleteAll() }
                }
            }
        } message: {
            Text("Their messages are removed from this phone.")
        }
        .confirmationDialog(
            "Delete This Request?",
            isPresented: Binding(
                get: { pendingDeletion != nil },
                set: { if !$0 { pendingDeletion = nil } }
            ),
            titleVisibility: .visible
        ) {
            Button("Delete Request", role: .destructive) {
                if let request = pendingDeletion {
                    pendingDeletion = nil
                    Task {
                        await $failure.attempt(Self.notDeletedTitle) { try await actions.delete(request) }
                    }
                }
            }
        } message: {
            Text("Its messages are removed from this phone.")
        }
        .failureAlert($failure)
    }

    private func accept(_ request: MobileAppMessageRequestRecord) async {
        await $failure.attempt(Self.notAcceptedTitle) {
            if let conversation = try await actions.accept(request) {
                openConversation(conversation)
            }
        }
    }

    static var notDeletedTitle: String {
        String(localized: "Request Not Deleted", comment: "Alert title.")
    }

    static var notAcceptedTitle: String {
        String(localized: "Request Not Accepted", comment: "Alert title.")
    }
}

/// The node hint an address carries, and its avatar's.
private func requestHint(_ address: String) -> MeshNodeHint? {
    (try? inspectPublicIdentity(address: address)).map {
        MeshNodeHint(bytes: $0.hint.bytes, text: $0.hint.text)
    }
}

private struct RequestRow: View {
    let request: MobileAppMessageRequestRecord

    var body: some View {
        HStack(spacing: 12) {
            if let hint = requestHint(request.senderAddress) {
                PeerAvatar(hint: hint, shape: .circle, diameter: 40)
            }
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text(verbatim: requestHint(request.senderAddress)?.text ?? request.senderAddress)
                        .fontWeight(request.unreadCount > 0 ? .semibold : .regular)
                        .monospaced()
                    if request.viaGroup {
                        Text("via group", comment: "Tag on a message request that came over a group, to this phone alone.")
                            .font(.caption2)
                            .padding(.horizontal, 5)
                            .padding(.vertical, 1)
                            .background(.quaternary, in: Capsule())
                    }
                    Spacer()
                    if let sentAt {
                        AgeText(since: sentAt, style: .compact)
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                    if request.unreadCount > 0 {
                        Circle()
                            .fill(Color.accentColor)
                            .frame(width: 9, height: 9)
                            .accessibilityLabel("\(request.unreadCount) unread")
                    }
                }
                if let last = request.lastMessage, !last.stored.isDeleted {
                    Text(verbatim: last.stored.body)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
            }
        }
    }

    private var sentAt: Date? {
        guard let last = request.lastMessage, last.stored.createdAtMs > 0 else { return nil }
        return Date(timeIntervalSince1970: Double(last.stored.createdAtMs) / 1000)
    }
}

/// One request's messages, read-only, over what can be done with it.
private struct RequestThreadView: View {
    let address: String
    let requests: [MessageRequestSummary]
    let actions: MessageRequestActions
    let openConversation: (DirectConversationSummary) -> Void

    @Environment(\.transcriptLoader) private var transcriptLoader
    @Environment(\.dismiss) private var dismiss
    @State private var messages: [ChatMessageSummary] = []
    @State private var confirmsDeletion = false
    @State private var saved = false
    @State private var failure: FailureNotice?

    private static let shown = 100

    /// The request as listed now; `nil` once it is gone.
    private var summary: MessageRequestSummary? {
        requests.first { $0.record.conversationAddress == address }
    }

    private var request: MobileAppMessageRequestRecord? { summary?.record }

    var body: some View {
        ScrollViewReader { proxy in
            ScrollView {
                LazyVStack(spacing: 4) {
                    ForEach(messages) { message in
                        ChatMessageBubble(message: message, security: .encrypted)
                            .id(message.id)
                    }
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 8)
            }
            .defaultScrollAnchor(.bottom)
            .onChange(of: messages.last?.id) { _, last in
                if let last { proxy.scrollTo(last, anchor: .bottom) }
            }
        }
        .safeAreaInset(edge: .bottom) {
            if let request {
                bar(request)
            }
        }
        .navigationTitle(Text(verbatim: requestHint(request?.senderAddress ?? address)?.text ?? address))
        .navigationBarTitleDisplayMode(.inline)
        .task(id: summary?.messageRevision) {
            let page = await transcriptLoader.newest(address, Self.shown)
            guard !Task.isCancelled else { return }
            messages = page.messages
            if let request { await actions.markRead(request) }
        }
        .onChange(of: request == nil) { _, gone in
            if gone { dismiss() }
        }
        .confirmationDialog(
            "Delete This Request?",
            isPresented: $confirmsDeletion,
            titleVisibility: .visible
        ) {
            Button("Delete Request", role: .destructive) {
                guard let request else { return }
                Task {
                    await $failure.attempt(RequestsView.notDeletedTitle) { try await actions.delete(request) }
                }
            }
        } message: {
            Text("Its messages are removed from this phone.")
        }
        .failureAlert($failure)
    }

    private func bar(_ request: MobileAppMessageRequestRecord) -> some View {
        VStack(spacing: 8) {
            if let handle = request.senderHandle, !handle.isEmpty {
                Text("Calls themselves “\(handle)” · Unverified", comment: "Over a message request's buttons: the name the sender attached to their messages, which nothing confirms.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            HStack(spacing: 12) {
                if !request.viaGroup {
                    Button {
                        Task {
                            await $failure.attempt(RequestsView.notAcceptedTitle) {
                                if let conversation = try await actions.accept(request) {
                                    openConversation(conversation)
                                }
                            }
                        }
                    } label: {
                        Text("Accept", comment: "Button that accepts a message request. A verb.")
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                }
                Button {
                    Task {
                        await $failure.attempt(Self.notSavedTitle) {
                            let conversation = try await actions.save(request)
                            saved = true
                            if let conversation { openConversation(conversation) }
                        }
                    }
                } label: {
                    Group {
                        if saved {
                            Text("Saved", comment: "A message request's sender, once saved as a peer.")
                        } else {
                            Text("Save", comment: "Button that saves a message request's sender as a peer. A verb.")
                        }
                    }
                    .frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
                .disabled(saved)
                Button(role: .destructive) {
                    confirmsDeletion = true
                } label: {
                    Text("Delete", comment: "Button that deletes a message request.")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
            }
        }
        .padding(.horizontal)
        .padding(.vertical, 10)
        .background(.bar)
    }

    private static var notSavedTitle: String {
        String(localized: "Peer Not Saved", comment: "Alert title: a message request's sender was not saved.")
    }
}
