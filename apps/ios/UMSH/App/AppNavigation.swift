import SwiftUI

/// The app's four top-level destinations, as tabs on iPhone and as the tab
/// bar or sidebar on iPad.
enum AppTab: String, Hashable, CaseIterable {
    case conversations
    case peers
    case map
    case settings
}

/// The pages Settings opens. On iPad the overview selects one and shows it
/// beside the list; on iPhone each is pushed.
enum SettingsPage: Hashable {
    case identity
    case radio
    case groups
    case routing
    case regionDatabase
    case diagnostics
    case about
    #if DEBUG
    case componentGallery
    #endif
}

extension EnvironmentValues {
    /// Show a node's whole page in the Peers tab, from wherever only part
    /// of it is on screen. Nil where there is no Peers tab to go to, such
    /// as a conversation's own window.
    @Entry var openPeerPage: (@MainActor (PeerSummary) -> Void)? = nil
}

// MARK: - Commands
//
// Each of these carries closures, which SwiftUI cannot compare: published as
// they are, every body that publishes one looks like a change to the menu
// bar, which updates the scene and runs the body again, without end. So each
// is equal to another by a key its publisher gives, naming everything its
// closures depend on that the closures do not read live (through `@State`
// or a binding) when they run.

/// What the menu bar and its keyboard shortcuts can do in a window that has
/// the tabs. Published by the window's root; nil in a window without them.
/// Its closures read only the root's state, so any two are interchangeable.
struct AppCommandActions: Equatable {
    var selectTab: @MainActor (AppTab) -> Void
    var newMessage: @MainActor () -> Void
    var newGroupChat: @MainActor () -> Void
    var showRequests: @MainActor () -> Void
    var searchChats: @MainActor () -> Void

    static func == (lhs: Self, rhs: Self) -> Bool { true }
}

/// What the menu bar can do to the conversation in front.
struct ConversationCommandActions: Equatable {
    /// What the closures below depend on: the conversation, the message a
    /// reply would quote, and which actions there are.
    var key: AnyHashable
    /// Reply to the newest message from someone else, or nil when there is
    /// none to reply to.
    var replyToLatest: (@MainActor () -> Void)?
    /// Show or hide the peer or group beside the transcript.
    var toggleInfo: @MainActor () -> Void
    /// Ask to delete the conversation, with the same confirmation as the
    /// list's, or nil where it cannot be deleted from here.
    var delete: (@MainActor () -> Void)?

    static func == (lhs: Self, rhs: Self) -> Bool { lhs.key == rhs.key }
}

/// What the menu bar can do to the node whose page is in front. Each is
/// nil where the page does not offer it.
struct PeerCommandActions: Equatable {
    /// What the closures below depend on: the node, and which actions
    /// there are.
    var key: AnyHashable
    var ping: (@MainActor () -> Void)?
    var share: (@MainActor () -> Void)?
    /// Manage Device, for a node this phone administers.
    var manage: (@MainActor () -> Void)?

    static func == (lhs: Self, rhs: Self) -> Bool { lhs.key == rhs.key }
}

extension FocusedValues {
    @Entry var appCommands: AppCommandActions?
    @Entry var conversationCommands: ConversationCommandActions?
    @Entry var peerCommands: PeerCommandActions?
}

/// Reports the persistent identifier of the scene session this view's window
/// belongs to, and reports it again if the view moves to another window.
/// SwiftUI says nothing of scene sessions; UIKit is where they live.
struct SceneSessionReader: UIViewRepresentable {
    let report: @MainActor (String?) -> Void

    func makeUIView(context: Context) -> ReaderView {
        let view = ReaderView()
        view.isUserInteractionEnabled = false
        view.report = report
        return view
    }

    func updateUIView(_ view: ReaderView, context: Context) {
        view.report = report
    }

    final class ReaderView: UIView {
        var report: (@MainActor (String?) -> Void)?

        override func didMoveToWindow() {
            super.didMoveToWindow()
            guard let window else { return }
            let id = window.windowScene?.session.persistentIdentifier
            // Not during the layout pass that moved the view: the report
            // sets state.
            Task { @MainActor [report] in report?(id) }
        }
    }
}
