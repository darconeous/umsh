import Foundation
import UMSHMobileCore

/// A message request, and how often its messages have changed.
struct MessageRequestSummary: Equatable, Sendable {
    let record: MobileAppMessageRequestRecord
    /// See ``DirectConversationSummary/messageRevision``.
    var messageRevision = 0
}

/// What the Requests screens do. Bundled like ``ChatMessageActions`` so the
/// list and the thread cannot drift apart.
struct MessageRequestActions: Sendable {
    /// Accept a direct request's sender, answering with their conversation.
    var accept: @MainActor @Sendable (MobileAppMessageRequestRecord) async throws -> DirectConversationSummary?
    /// Save the sender as a peer. For a direct request this accepts it too,
    /// and answers with the conversation.
    var save: @MainActor @Sendable (MobileAppMessageRequestRecord) async throws -> DirectConversationSummary?
    var delete: @MainActor @Sendable (MobileAppMessageRequestRecord) async throws -> Void
    var deleteAll: @MainActor @Sendable () async throws -> Void
    var markRead: @MainActor @Sendable (MobileAppMessageRequestRecord) async -> Void

    static let unavailable = MessageRequestActions(
        accept: { _ in nil },
        save: { _ in nil },
        delete: { _ in },
        deleteAll: {},
        markRead: { _ in }
    )
}

extension AppRuntime {
    var messageRequestActions: MessageRequestActions {
        MessageRequestActions(
            accept: { [weak self] request in
                try await self?.acceptMessageRequest(request)
            },
            save: { [weak self] request in
                try await self?.saveMessageRequestSender(request)
            },
            delete: { [weak self] request in
                try await self?.run { try await $0.declineMessageRequest(address: request.conversationAddress) }
            },
            deleteAll: { [weak self] in
                try await self?.run { try await $0.declineAllMessageRequests() }
            },
            markRead: { [weak self] request in
                guard request.unreadCount > 0 else { return }
                _ = try? await self?.run {
                    try await $0.markMessageRequestRead(address: request.conversationAddress)
                }
            }
        )
    }

    private func acceptMessageRequest(
        _ request: MobileAppMessageRequestRecord
    ) async throws -> DirectConversationSummary? {
        let address = try await run { try await $0.acceptMessageRequest(address: request.conversationAddress) }
        return conversations.first { $0.conversationAddress == address }
    }

    private func saveMessageRequestSender(
        _ request: MobileAppMessageRequestRecord
    ) async throws -> DirectConversationSummary? {
        _ = try await run {
            try await $0.savePeer(input: request.senderAddress, alias: nil, startConversation: false)
        }
        guard !request.viaGroup else { return nil }
        return conversations.first { $0.conversationAddress == request.conversationAddress }
    }
}
