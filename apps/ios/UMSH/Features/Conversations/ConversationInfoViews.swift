import SwiftUI

/// The group behind an open Group Chat, reached from the transcript
/// header the way a peer's profile is.
struct GroupConversationDetailView: View {
    let conversation: GroupConversationSummary
    /// The group-management operations, for the row leading to the group
    /// itself. `enterConversation` is deliberately not offered here: it is
    /// this conversation.
    var groupActions: GroupActions = .unavailable
    var setNotifications: (GroupSummary, Bool) async throws -> Void = { _, _ in }
    /// Erase the transcript; throws why it was not.
    var clearMessages: (() async throws -> Void)? = nil
    /// Counted when the sheet appears rather than carried on the summary, which
    /// holds only the tail of the transcript.
    var countMessages: () async -> Int = { 0 }

    /// What the toggle shows until the store comes back with the new value.
    /// Without it the switch springs back mid-write, which reads as a failure
    /// even though the write is on its way.
    @State private var pendingNotifications: Bool?
    @State private var messageCount: Int?
    @State private var failure: FailureNotice?
    /// Whether test messages on `EMERGENCY` notify. The runtime reads the
    /// same key.
    @AppStorage("notifications.testMessages") private var testMessageAlerts = false

    var body: some View {
        Form {
            Section {
                NavigationLink {
                    GroupDetailView(
                        group: conversation.group,
                        actions: groupWithoutConversationEntry
                    )
                } label: {
                    IdentityHeader { diameter in
                        GroupAvatar(group: conversation.group, size: diameter)
                    } content: {
                        IdentityHeaderText(title: conversation.group.title, subtitle: conversation.group.kindLabel)
                    }
                }
            } footer: {
                Text("The group itself: how to invite someone and how to leave.")
            }
            Section {
                Toggle("Notifications", isOn: Binding(
                    get: { pendingNotifications ?? conversation.group.notificationsEnabled },
                    set: { enabled in
                        pendingNotifications = enabled
                        Task {
                            await $failure.attempt(
                                String(
                                    localized: "Group Not Changed",
                                    comment: "Alert title: a group's alias, region, hops or notifications were not saved."
                                )
                            ) { try await setNotifications(conversation.group, enabled) }
                            // The store has reloaded by now, so hand the toggle
                            // back to it—including when the write failed and
                            // the honest answer is the old value.
                            pendingNotifications = nil
                        }
                    }
                ))
            } footer: {
                Text("Messages in this group still arrive and still count as unread. This decides only whether they interrupt you.")
            }
            if conversation.group.isEmergency {
                // Its own section: the footer above describes the switch for
                // the whole group, and test messages never count as unread.
                Section {
                    Toggle(
                        String(localized: "Test Messages", comment: "Switch on the EMERGENCY group's page: whether messages starting with TEST: notify."),
                        isOn: $testMessageAlerts
                    )
                }
            }
            ConversationMetadataSection(
                identifierLabel: "Identifier", identifier: conversation.group.groupHintHex,
                messageCount: messageCount
            )
            if let clearMessages, let messageCount {
                ClearMessagesSection(
                    messageCount: messageCount,
                    warning: "The message history on this phone is erased. Nothing is sent, and everyone else in the group keeps their copy.",
                    clear: {
                        await $failure.attempt(ChatMessageActions.messagesNotClearedTitle) {
                            try await clearMessages()
                        }
                    }
                )
            }
            let behavior = conversation.group.protocolBehavior
            if !behavior.isEmpty {
                Section("How This Group Works") {
                    ForEach(behavior, id: \.self) { statement in
                        Text(statement)
                            .font(.callout)
                            .foregroundStyle(.secondary)
                    }
                }
            }
        }
        .navigationTitle(conversation.group.title)
        .task { messageCount = await countMessages() }
        .failureAlert($failure)
    }

    /// Entering the conversation is what got the user here, so the group
    /// sheet must not offer it as a way onward.
    private var groupWithoutConversationEntry: GroupActions {
        var actions = groupActions
        actions.enterConversation = nil
        return actions
    }
}

private struct ConversationMetadataSection: View {
    let identifierLabel: String
    let identifier: String
    let messageCount: Int?

    var body: some View {
        Section("Conversation") {
            LabeledContent(identifierLabel) {
                Text(identifier).font(.body.monospaced())
            }
            LabeledContent("Messages", value: messageCount.map(String.init) ?? "…")
        }
    }
}

/// Erase a conversation's transcript, worded the same for both kinds.
///
/// Kept apart from deleting the conversation: the row, its draft, and its
/// place in the wire stream all survive, so this is the action for a
/// conversation the user intends to keep using.
struct ClearMessagesSection: View {
    let messageCount: Int
    let warning: String
    let clear: () async -> Void

    @State private var confirms = false

    var body: some View {
        Section {
            Button("Clear All Messages", role: .destructive) { confirms = true }
                .disabled(messageCount == 0)
                .confirmationDialog(
                    "Clear All Messages?",
                    isPresented: $confirms,
                    titleVisibility: .visible
                ) {
                    Button(role: .destructive) {
                        Task { await clear() }
                    } label: {
                        Text("Clear \(messageCount) Messages", comment: "Confirms erasing a conversation. Has plural variants.")
                    }
                    Button("Cancel", role: .cancel) {}
                } message: {
                    Text(warning)
                }
        } footer: {
            Text(warning)
        }
    }
}
