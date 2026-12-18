import SwiftUI

/// The app's four top-level destinations, as tabs on iPhone and as the tab
/// bar or sidebar on iPad.
enum AppTab: String, Hashable, CaseIterable {
    case conversations
    case peers
    case map
    case settings

    /// The section's name, as the tab bar, the section control and the
    /// window's title say it.
    var title: LocalizedStringResource {
        switch self {
        case .conversations: LocalizedStringResource("Chats", comment: "Section name: the list of conversations. Tab, section control and window title.")
        case .peers: LocalizedStringResource("Peers", comment: "Section name: the list of known nodes. Tab, section control and window title.")
        case .map: LocalizedStringResource("Map", comment: "Section name: the map of nodes. Tab, section control and window title.")
        case .settings: LocalizedStringResource("Settings", comment: "Section name: the app's settings. Tab, section control and window title.")
        }
    }

    var systemImage: String {
        switch self {
        case .conversations: "bubble.left.and.bubble.right"
        case .peers: "point.3.connected.trianglepath.dotted"
        case .map: "map"
        case .settings: "gearshape"
        }
    }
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

// MARK: - Sections at regular width
//
// Where the width is regular there is no tab bar: it would take a band of its
// own across the top of the window. The control that switches sections sits
// at the top of each section's sidebar instead.

extension EnvironmentValues {
    /// The window's section, for the control that switches it. Nil in a
    /// window without sections, such as a conversation's own.
    @Entry var appSection: Binding<AppTab>? = nil

    /// Whether an inspector beside the detail leaves the detail room of its
    /// own. Where it would not, a split view makes room by hiding the
    /// sidebar, which holds the section control; so an inspector opens as a
    /// sheet instead.
    @Entry var inspectorFits = true
}

/// The narrowest an inspector opens at, and what it must leave beside it.
enum InspectorRoom {
    static let inspectorWidth: CGFloat = 320
    static let contentWidth: CGFloat = 320
}

/// Chats, Peers, Map and Settings, at the top of a section's sidebar: a
/// segmented control of their glyphs, or where the sidebar is too narrow for
/// that beside the bar's buttons, one button that shows the section and
/// opens a menu of all four. Draws nothing where the window has no sections.
struct AppSectionPicker: View {
    /// Whether to draw the single button rather than the segments.
    var isCompact = false
    @Environment(\.appSection) private var section

    var body: some View {
        if let section {
            if isCompact {
                Menu {
                    Picker(selection: section) {
                        options.labelStyle(.titleAndIcon)
                    } label: {
                        label
                    }
                    .pickerStyle(.inline)
                } label: {
                    Label {
                        Text(section.wrappedValue.title)
                    } icon: {
                        Image(systemName: section.wrappedValue.systemImage)
                    }
                    .labelStyle(.iconOnly)
                }
                .accessibilityLabel(Text(section.wrappedValue.title))
                .accessibilityHint(label)
            } else {
                Picker(selection: section) {
                    options.labelStyle(.iconOnly)
                } label: {
                    label
                }
                .pickerStyle(.segmented)
                // A bar item is offered a button's width, which would crush it.
                .fixedSize()
            }
        }
    }

    private var options: some View {
        ForEach(AppTab.allCases, id: \.self) { tab in
            Label {
                Text(tab.title)
            } icon: {
                Image(systemName: tab.systemImage)
            }
            .tag(tab)
        }
    }

    private var label: Text {
        Text("Section", comment: "Accessibility label of the control that switches between Chats, Peers, Map and Settings.")
    }
}

/// A section's list beside what it selects, where the width is regular, with
/// the section control in the list's bar.
///
/// The list is never hidden: it holds the section control, so a window
/// without it would have no way to another section, nor any way back to the
/// list. There is no sidebar button, and whatever else hides the column—the
/// Mac's View menu, a drag of the divider—finds it put straight back.
struct TabSplitView<List: View, Detail: View>: View {
    /// How many buttons the section puts in the list's bar beside the
    /// control, which decides how wide the list must be for the segments.
    var barButtons = 0
    @ViewBuilder var list: List
    @ViewBuilder var detail: Detail

    @State private var columns = NavigationSplitViewVisibility.all
    @State private var listWidth: CGFloat = 0
    @State private var detailWidth: CGFloat = 0

    var body: some View {
        NavigationSplitView(columnVisibility: alwaysBoth) {
            list
                .navigationSplitViewColumnWidth(min: 320, ideal: 360)
                .onGeometryChange(for: CGFloat.self) { $0.size.width } action: { listWidth = $0 }
                // Leading, so it stays put from one section to the next
                // whatever buttons each one has, and in place of the title,
                // which the control already says.
                .toolbar {
                    ToolbarItem(placement: .topBarLeading) {
                        // Too narrow for the segments beside the section's
                        // buttons, the bar would fold the control away into
                        // its overflow menu.
                        AppSectionPicker(isCompact: listWidth > 0 && listWidth < segmentsNeed)
                    }
                }
                .toolbar(removing: .title)
                .toolbar(removing: .sidebarToggle)
        } detail: {
            detail
                .onGeometryChange(for: CGFloat.self) { $0.size.width } action: { detailWidth = $0 }
                .environment(
                    \.inspectorFits,
                    detailWidth >= InspectorRoom.inspectorWidth + InspectorRoom.contentWidth
                )
        }
        .navigationSplitViewStyle(.balanced)
    }

    /// The list width the segments fit in beside the section's buttons: the
    /// segments and the bar's margins, and a button's width for each.
    private var segmentsNeed: CGFloat {
        190 + 52 * CGFloat(barButtons)
    }

    /// The columns as the split view sees them: any change away from both is
    /// taken, so the split view's own state moves, and then undone, which
    /// sends both back. Refusing the change outright would leave a column the
    /// split view had already hidden hidden, with nothing here changing to
    /// show it again.
    private var alwaysBoth: Binding<NavigationSplitViewVisibility> {
        Binding(
            get: { columns },
            set: { visibility in
                columns = visibility
                guard visibility != .all else { return }
                Task { @MainActor in columns = .all }
            }
        )
    }
}

// MARK: - Window title
//
// The window's title, as the Mac's title bar, the app switcher and Stage
// Manager show it, names what the window is showing: the conversation, the
// node. The views that know claim it while they are on screen; a preference
// would not do, since what claims it is hosted apart from the root—a column
// of a split view, a pushed page, an inspector—and preferences stop there.

/// What the window's title names: the newest claim of the views on screen.
@MainActor
@Observable
final class WindowTitle {
    private var claims: [(id: UUID, title: String)] = []

    /// The title of the view that came on screen last, of those claiming one.
    var current: String? { claims.last?.title }

    fileprivate func claim(_ id: UUID, _ title: String) {
        if let index = claims.firstIndex(where: { $0.id == id }) {
            claims[index].title = title
        } else {
            claims.append((id, title))
        }
    }

    fileprivate func release(_ id: UUID) {
        claims.removeAll { $0.id == id }
    }
}

extension EnvironmentValues {
    /// The window's title. Nil where nothing writes one.
    @Entry var windowTitle: WindowTitle? = nil
}

extension View {
    /// Names the window after `title` while this view is on screen, unless
    /// something that came on screen later names it too. Nil claims nothing.
    func windowTitle(_ title: String?) -> some View {
        modifier(WindowTitleClaim(title: title))
    }
}

private struct WindowTitleClaim: ViewModifier {
    let title: String?
    @Environment(\.windowTitle) private var windowTitle
    @State private var id = UUID()
    @State private var isOnScreen = false

    func body(content: Content) -> some View {
        content
            .onAppear {
                isOnScreen = true
                update()
            }
            .onDisappear {
                isOnScreen = false
                windowTitle?.release(id)
            }
            .onChange(of: title) { update() }
    }

    private func update() {
        guard let windowTitle, isOnScreen else { return }
        if let title {
            windowTitle.claim(id, title)
        } else {
            windowTitle.release(id)
        }
    }
}

/// Writes `title` to the window scene this view is in.
struct WindowSceneTitle: UIViewRepresentable {
    let title: String

    func makeUIView(context: Context) -> TitleView {
        let view = TitleView()
        view.isUserInteractionEnabled = false
        view.title = title
        return view
    }

    func updateUIView(_ view: TitleView, context: Context) {
        view.title = title
    }

    final class TitleView: UIView {
        var title = "" {
            didSet { apply() }
        }

        override func didMoveToWindow() {
            super.didMoveToWindow()
            apply()
        }

        private func apply() {
            guard let scene = window?.windowScene, scene.title != title else { return }
            scene.title = title
        }
    }
}
