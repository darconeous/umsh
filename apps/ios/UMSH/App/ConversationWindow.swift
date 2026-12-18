import SwiftUI

/// A conversation alone in a window of its own, on iPad.
///
/// It reads the same runtime as the main window and writes through the same
/// operations, so a message sent here shows in the main window's list at
/// once. It has no tabs, so nothing here navigates elsewhere: a peer page's
/// Show on Map and Open in Peers are absent, and Companion Radio opens as a
/// sheet over the transcript.
@MainActor
struct ConversationWindow: View {
    /// The `WindowGroup` these windows belong to.
    static let sceneID = "conversation"

    @Bindable var runtime: AppRuntime
    /// The conversation's list item id, `direct:…` or `group:…`.
    let itemID: String

    @State private var showsRadioDetail = false

    private var groupActions: GroupConversationActions {
        GroupConversationActions(
            start: runtime.startGroupConversation,
            conversation: runtime.groupConversation(at:),
            delete: runtime.deleteGroupConversation,
            requestMemberIdentity: runtime.requestMemberIdentity,
            setNotifications: runtime.setGroupNotifications,
            certifyEmergency: { try runtime.certifyEmergency() }
        )
    }

    /// Group management, for the group page the transcript's info leads
    /// to. Opening a group's conversation from there opens it in place.
    private var groupManagementActions: GroupActions {
        runtime.groupActions { _ in }
    }

    private var conversation: Binding<ConversationListItem>? {
        guard let fallback = runtime.conversationItems.first(where: { $0.id == itemID }) else { return nil }
        return Binding(
            get: { runtime.conversationItems.first(where: { $0.id == itemID }) ?? fallback },
            set: { updated in
                // As in the list: the items are derived from the runtime,
                // and a direct conversation's local edit is written back to
                // what they are derived from.
                guard case let .direct(direct) = updated,
                      let index = runtime.conversations.firstIndex(where: { $0.id == direct.id })
                else { return }
                runtime.conversations[index] = direct
            }
        )
    }

    var body: some View {
        NavigationStack {
            if let conversation {
                ConversationThreadView(
                    conversation: conversation,
                    radioSnapshot: runtime.radioSnapshot,
                    messageActions: runtime.messageActions,
                    peerActions: runtime.peerActions,
                    groupActions: groupActions,
                    groupManagementActions: groupManagementActions,
                    conversations: $runtime.conversations,
                    peers: runtime.peers,
                    placement: .window
                )
            } else if runtime.isLoadingIdentity {
                ProgressView()
            } else {
                ContentUnavailableView {
                    Label {
                        Text("No Conversation", comment: "Title of a conversation window whose conversation was deleted.")
                    } icon: {
                        Image(systemName: "bubble.left.and.bubble.right")
                    }
                }
            }
        }
        .sheet(isPresented: $showsRadioDetail) {
            NavigationStack {
                RadioDetailView(
                    snapshot: $runtime.radioSnapshot,
                    connect: runtime.connectRadio,
                    reconnect: runtime.reconnectRadio,
                    refresh: runtime.refreshRadio,
                    disconnect: runtime.disconnectRadio,
                    forget: runtime.forgetRadio,
                    factoryReset: runtime.factoryResetRadio,
                    reboot: runtime.rebootRadio,
                    discoverRadios: runtime.discoverRadios,
                    selectRadio: runtime.selectRadio,
                    stopDiscovery: runtime.stopRadioDiscovery,
                    peerActions: runtime.peerActions,
                    conversations: $runtime.conversations,
                    messageActions: runtime.messageActions,
                    strandedRadios: runtime.strandedRadios,
                    isRevokingStrandedRadios: runtime.isRevokingClaimedRadios,
                    retryRevocation: runtime.retryClaimedRadioRevocation,
                    showsDoneButton: true
                )
            }
            .presentationSizing(.form)
        }
        .appEnvironment(runtime)
        .environment(\.openRadioDetail) { showsRadioDetail = true }
        // The radio item is in every window: there is one radio, whichever
        // window reports it.
        .environment(
            \.radioToolbarContext,
            RadioToolbarContext(
                snapshot: runtime.radioSnapshot,
                reconnectRadio: runtime.reconnectRadio,
                selectRadio: runtime.selectRadio,
                disconnectRadio: runtime.disconnectRadio,
                openDetails: { showsRadioDetail = true }
            )
        )
    }
}

/// Observes the delegate for a conversation window, as `AppRootHost` does
/// for the main one, so a runtime swap rebuilds it over the new runtime.
struct ConversationWindowHost: View {
    @ObservedObject var delegate: AppDelegate
    let itemID: String?
    /// The window is named after its conversation, which claims the title.
    @State private var windowTitle = WindowTitle()

    var body: some View {
        if let itemID {
            ConversationWindow(runtime: delegate.runtime, itemID: itemID)
                .id(ObjectIdentifier(delegate.runtime))
                .environment(\.windowTitle, windowTitle)
                // Always written, so a window whose conversation is gone
                // stops carrying its name.
                .background {
                    WindowSceneTitle(title: windowTitle.current ?? "")
                }
        }
    }
}
