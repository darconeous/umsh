import SwiftUI

/// The menu bar on iPad, and the keyboard shortcuts it lists when Command is
/// held. Each command acts on the window in front, through what that window
/// publishes as focused values; one the window has nothing for is disabled.
struct AppCommands: Commands {
    @FocusedValue(\.appCommands) private var app
    @FocusedValue(\.conversationCommands) private var conversation
    @FocusedValue(\.peerCommands) private var peer

    var body: some Commands {
        CommandGroup(before: .sidebar) {
            tabButton(.conversations, key: "1") {
                Text("Chats", comment: "Menu bar command: show the Chats tab.")
            }
            tabButton(.peers, key: "2") {
                Text("Peers", comment: "Menu bar command: show the Peers tab.")
            }
            tabButton(.map, key: "3") {
                Text("Map", comment: "Menu bar command: show the Map tab.")
            }
            tabButton(.settings, key: "4") {
                Text("Settings", comment: "Menu bar command: show the Settings tab.")
            }
            Divider()
        }

        CommandMenu(Text("Chat", comment: "Menu bar menu: commands for conversations.")) {
            Button {
                app?.newMessage()
            } label: {
                Text("New Message", comment: "Menu bar command: start a conversation with a peer.")
            }
            .keyboardShortcut("n")
            .disabled(app == nil)

            Button {
                app?.newGroupChat()
            } label: {
                Text("New Group Chat…", comment: "Menu bar command: start a conversation in a group.")
            }
            .keyboardShortcut("n", modifiers: [.command, .shift])
            .disabled(app == nil)

            Divider()

            Button {
                conversation?.replyToLatest?()
            } label: {
                Text("Reply", comment: "Menu bar command: reply to the newest message from someone else.")
            }
            .keyboardShortcut("r")
            .disabled(conversation?.replyToLatest == nil)

            Button {
                app?.searchChats()
            } label: {
                Text("Search Chats", comment: "Menu bar command: search the conversation list.")
            }
            .keyboardShortcut("f")
            .disabled(app == nil)

            Divider()

            Button {
                app?.showRequests()
            } label: {
                Text("Show Requests", comment: "Menu bar command: show messages from senders not yet accepted.")
            }
            .keyboardShortcut("r", modifiers: [.command, .option])
            .disabled(app == nil)

            Button {
                conversation?.toggleInfo()
            } label: {
                Text("Show Peer Info", comment: "Menu bar command: show or hide the peer or group beside the conversation.")
            }
            .keyboardShortcut("i", modifiers: [.command, .option])
            .disabled(conversation == nil)

            Divider()

            Button(role: .destructive) {
                conversation?.delete?()
            } label: {
                Text("Delete Conversation…", comment: "Menu bar command: delete the conversation in front, after a confirmation.")
            }
            .keyboardShortcut(.delete)
            .disabled(conversation?.delete == nil)
        }

        CommandMenu(Text("Peer", comment: "Menu bar menu: commands for the node whose page is in front.")) {
            Button {
                peer?.ping?()
            } label: {
                Text("Ping", comment: "Menu bar command, a verb: ping the node in front.")
            }
            .keyboardShortcut("p", modifiers: [.command, .shift])
            .disabled(peer?.ping == nil)

            Button {
                peer?.share?()
            } label: {
                Text("Share", comment: "Menu bar command, a verb: share the node in front.")
            }
            .disabled(peer?.share == nil)

            Button {
                peer?.manage?()
            } label: {
                Text("Manage", comment: "Menu bar command, a verb: manage the device in front.")
            }
            .disabled(peer?.manage == nil)
        }
    }

    private func tabButton(_ tab: AppTab, key: KeyEquivalent, @ViewBuilder label: () -> Text) -> some View {
        Button {
            app?.selectTab(tab)
        } label: {
            label()
        }
        .keyboardShortcut(key)
        .disabled(app == nil)
    }
}
