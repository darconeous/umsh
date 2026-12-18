import CoreLocation
import Foundation
import SwiftUI

/// A node's page: its name, what can be done with it, the facts people check,
/// where it is, and the rest of what this phone knows about it.
///
/// Ordered by how often each part is wanted. Ping and the route have screens
/// of their own, opened from here.
struct PeerDetailView: View {
    /// The entry as it stood when this view was pushed. Anchors identity, and
    /// stands in if the peer is removed while the view is open.
    private let pushedPeer: PeerSummary

    /// This peer as it stands now. A peer's details change while this view is
    /// open—an identity response lands, or a reply teaches a route—and a
    /// value captured at push time would show none of it. Resolved by address
    /// so call sites that construct a synthetic summary (the radio's own
    /// identity, a device being set up) still converge on the stored row.
    private var peer: PeerSummary {
        actions.knownPeers.first {
            $0.identity.canonicalAddress == pushedPeer.identity.canonicalAddress
        } ?? pushedPeer
    }

    @Binding var radioSnapshot: RadioSnapshot
    @Binding var conversations: [DirectConversationSummary]
    /// What this page can do with the node. One bundle so the page is the
    /// same wherever it is opened from.
    let actions: PeerActions
    let messageActions: ChatMessageActions
    /// Set when the page is opened from the conversation it would otherwise
    /// open: Message goes back there instead of pushing a second copy.
    let returnToConversation: (() -> Void)?

    @State private var destination: PeerPageDestination?
    @State private var isOpeningConversation = false
    @State private var showsPing = false
    /// This visit's pings, kept here so closing and reopening the Ping sheet
    /// keeps them.
    @State private var pingHistory: [PingRecord] = []
    @State private var showsShare = false
    @State private var isRefreshingIdentity = false
    @State private var isSendingIdentityRequest = false
    @State private var failure: FailureNotice?
    // The pushed view keeps its own copy so a saved alias is visible
    // immediately even though the parent's peer list refreshes later.
    @State private var currentAlias: String?
    // Same reasoning for the favorite: the star must flip the moment it is
    // tapped, not when the parent's peer list refresh reaches this view.
    @State private var currentFavorite: Bool
    /// What the watch switch was just set to, held only until the stored row
    /// catches up. Unlike the favorite flag, this one also clears itself—
    /// the watch coming due disarms it—so the stored value wins the moment
    /// it moves rather than the local copy standing in indefinitely.
    @State private var pendingWatch: Bool?
    /// What the Automatic PFS switch was just set to, until the store reloads.
    @State private var pendingAutoPfs: Bool?
    /// What the Messages switch was just set to, until the store reloads.
    @State private var pendingConversationNotifications: Bool?
    /// What is in the name field. Empty means the peer has no name of this
    /// phone's choosing and goes by whatever it advertises, which is what
    /// the field shows as its placeholder.
    @State private var nameDraft: String
    @FocusState private var isNamingFocused: Bool
    @State private var route: PeerRoute?
    @State private var distance: PeerDistance?
    @State private var messageCount: Int?
    @State private var showsClearDialog = false
    @State private var showsRemovalDialog = false
    /// Whether this page is the one on screen rather than under a page
    /// pushed over it, so only that one answers the menu bar.
    @State private var isInFront = false
    /// Whether the wide layout has room for its sections side by side.
    @State private var usesTwoColumns = true
    @Environment(\.dismiss) private var dismiss
    @Environment(\.showOnMap) private var showOnMap
    @Environment(\.openPeerPage) private var openPeerPage
    @Environment(\.readPhonePositionIfAuthorized) private var readPhonePositionIfAuthorized

    /// How the page is laid out: a list on iPhone, wide where the width
    /// is regular, or only its first part beside a conversation.
    let layout: PeerPageLayout

    init(
        peer: PeerSummary,
        radioSnapshot: Binding<RadioSnapshot>,
        conversations: Binding<[DirectConversationSummary]> = .constant([]),
        actions: PeerActions = .unavailable,
        messageActions: ChatMessageActions = .unavailable,
        returnToConversation: (() -> Void)? = nil,
        layout: PeerPageLayout = .list
    ) {
        self.pushedPeer = peer
        _radioSnapshot = radioSnapshot
        _conversations = conversations
        self.actions = actions
        self.messageActions = messageActions
        self.returnToConversation = returnToConversation
        self.layout = layout
        _currentAlias = State(initialValue: peer.alias)
        _nameDraft = State(initialValue: peer.alias ?? "")
        _currentFavorite = State(initialValue: peer.isFavorite)
    }

    var body: some View {
        laidOut
        // No navigation title: the name is the first thing on the page, and
        // printing it twice reads as two different facts. The window's title
        // is another matter: that is what names the window.
        .navigationBarTitleDisplayMode(.inline)
        .windowTitle(peer.listName)
        .contentMargins(.top, 0, for: .scrollContent)
        // Beside a conversation the bar belongs to the transcript, so Share
        // is a tile there and the favorite waits for the whole page.
        .toolbar {
            if layout != .inspector {
                toolbar
            }
        }
        // Return commits the name, and so does scrolling away from it. But
        // leaving the screen outright is the case worth catching: a name
        // typed and then navigated away from is one the operator believes
        // they gave this node.
        .scrollDismissesKeyboard(.interactively)
        .onAppear { isInFront = true }
        .onDisappear {
            isInFront = false
            Task { await saveName() }
        }
        // Published from a view of its own that exists only while this page
        // answers the menu bar. Several pages can be alive in one scene—
        // under a push, in another tab, beside a conversation—and SwiftUI
        // does not say which of several scene values wins, so the pages not
        // in front publish nothing rather than a nil that could mask the one
        // that is. Toggling a background, not a wrapper, leaves the page's
        // own views and their state alone.
        .background {
            if answersMenuBar {
                Color.clear
                    .focusedSceneValue(\.peerCommands, commands)
            }
        }
        // Anything inbound from this peer is what teaches the MAC a route, so
        // the cached route on screen is stale exactly when we hear from them.
        .task(id: RouteRefreshKey(address: peer.identity.canonicalAddress, lastHeard: peer.lastHeard)) {
            await loadRoute()
        }
        .task(id: DistanceKey(peer: location, radio: radioSnapshot.position)) {
            await measureDistance()
        }
        .task(id: conversation?.messageRevision) {
            guard let conversation else { return }
            messageCount = await messageActions.countMessages(conversation.conversationAddress)
        }
        .task(id: isRefreshingIdentity) {
            // A request is shown as outstanding for as long as a reply could
            // take, or until one lands—whichever is first.
            guard isRefreshingIdentity else { return }
            try? await Task.sleep(for: HintDiscoveryButton.wait)
            isRefreshingIdentity = false
        }
        .onChange(of: peer.advertisedIdentity) { _, _ in isRefreshingIdentity = false }
        .onChange(of: peer.autoPfs) { _, _ in pendingAutoPfs = nil }
        .onChange(of: peer.notifyWhenHeard) { _, _ in
            // The stored row moved: either the write landed, or the watch
            // came due and disarmed itself while this page was open.
            pendingWatch = nil
        }
        .navigationDestination(item: $destination) { destination in
            destinationView(destination)
        }
        .sheet(isPresented: $showsPing) {
            PingSheet(
                peer: peer,
                actions: actions,
                radioName: radioSnapshot.name,
                history: $pingHistory,
                browsing: peerBrowsing,
                onRouteChanged: { Task { await loadRoute() } }
            )
            .presentationSizing(.form)
        }
        .sheet(isPresented: $showsShare) {
            IdentityCodeSheet(peer: peer)
                .presentationSizing(.form)
        }
        .failureAlert($failure)
        .transientNoticePresenter()
    }

    // MARK: Layouts

    @ViewBuilder
    private var laidOut: some View {
        switch layout {
        case .list: listLayout
        case .wide: wideLayout
        case .inspector: inspectorLayout
        }
    }

    private var listLayout: some View {
        List {
            Section {
                hero
                    .frame(maxWidth: .infinity)
                    .cardListRow()
                if !verbs.isEmpty {
                    verbTiles(verbs)
                        .cardListRow()
                }
                if offersAddToPeers {
                    addToPeersButton
                        .cardListRow()
                }
                glanceStrip
                    .cardListRow()
                if let mapNode {
                    mapCard(mapNode)
                        .cardListRow()
                }
            }

            notificationsSection
            pfsSection
            aboutSection
            destructiveSection
        }
    }

    /// The page across a wide column: the verbs beside the name, then the
    /// sections in two columns once there is room for two. Cards rather
    /// than a list, since a list cannot set sections side by side.
    private var wideLayout: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 24) {
                wideHeader
                glanceStrip
                wideSections
                if offersDestructive {
                    GroupedCard {
                        destructiveRows
                    }
                }
            }
            .padding(.horizontal, 32)
            .padding(.vertical, 20)
        }
        .background(Color(uiColor: .systemGroupedBackground))
        .onGeometryChange(for: Bool.self) { geometry in
            geometry.size.width >= Self.twoColumnWidth
        } action: { fits in
            usesTwoColumns = fits
        }
    }

    /// The narrowest page that still gives each of two columns room for a
    /// switch row and a readable map.
    nonisolated private static let twoColumnWidth: CGFloat = 640

    private var wideHeader: some View {
        let layout = usesTwoColumns
            ? AnyLayout(HStackLayout(alignment: .center, spacing: 24))
            : AnyLayout(VStackLayout(alignment: .leading, spacing: 16))
        return layout {
            IdentityHeader(style: .profile) { diameter in
                PeerAvatar(peer: peer, diameter: diameter)
            } content: {
                nameAndSubtitle(alignment: .leading)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            if !verbs.isEmpty || offersAddToPeers {
                VStack(spacing: 8) {
                    if !verbs.isEmpty {
                        verbTiles(verbs)
                    }
                    if offersAddToPeers {
                        addToPeersButton
                    }
                }
                // Tiles as wide as on a phone, not stretched across the
                // page.
                .frame(maxWidth: usesTwoColumns ? CGFloat(max(verbs.count, 3)) * 112 : .infinity)
            }
        }
        .padding(.top, 8)
    }

    /// Where it is and how it is reached on the leading side; what this
    /// phone does about it and what it is on the trailing side.
    @ViewBuilder
    private var wideSections: some View {
        let hasLeading = mapNode != nil || shownRoute != nil
        let layout = usesTwoColumns && hasLeading
            ? AnyLayout(HStackLayout(alignment: .top, spacing: 24))
            : AnyLayout(VStackLayout(alignment: .leading, spacing: 24))
        layout {
            if hasLeading {
                VStack(alignment: .leading, spacing: 24) {
                    if let mapNode {
                        mapCard(mapNode, height: 260)
                    }
                    if let shownRoute {
                        GroupedCard {
                            routeRail(shownRoute)
                        } header: {
                            routeHeader(shownRoute)
                        }
                    }
                }
                .frame(maxWidth: .infinity, alignment: .top)
            }
            VStack(alignment: .leading, spacing: 24) {
                if offersNotifications {
                    GroupedCard {
                        notificationRows
                    } header: {
                        notificationsHeader
                    }
                }
                if offersPfs {
                    GroupedCard {
                        pfsRows
                    }
                }
                GroupedCard {
                    aboutRows
                } header: {
                    aboutHeader
                }
            }
            .frame(maxWidth: .infinity, alignment: .top)
        }
    }

    /// Beside a conversation: the page's first screen and its route, with
    /// the way to the rest of it.
    private var inspectorLayout: some View {
        List {
            Section {
                hero
                    .frame(maxWidth: .infinity)
                    .cardListRow()
                verbTiles(inspectorVerbs, sharing: true)
                    .cardListRow()
                if offersAddToPeers {
                    addToPeersButton
                        .cardListRow()
                }
                glanceStrip
                    .cardListRow()
                if let mapNode {
                    mapCard(mapNode)
                        .cardListRow()
                }
            }
            if let shownRoute {
                Section {
                    routeRail(shownRoute)
                } header: {
                    routeHeader(shownRoute)
                }
            }
            notificationsSection
            if let openPeerPage {
                Section {
                    Button {
                        openPeerPage(peer)
                    } label: {
                        GroupedCardLinkLabel {
                            Text("Open Peer Page", comment: "Button beside a conversation: show the node's whole page in Peers.")
                        }
                    }
                    .accessibilityIdentifier("peer.openPage")
                }
            }
        }
    }

    // MARK: Hero

    private var hero: some View {
        IdentityHeader(style: .hero) { diameter in
            PeerAvatar(peer: peer, diameter: diameter)
        } content: {
            nameAndSubtitle(alignment: .center)
        }
        .padding(.top, 4)
    }

    /// The name, editable where this phone can rename the node, over what
    /// the node is.
    private func nameAndSubtitle(alignment: HorizontalAlignment) -> some View {
        let textAlignment: TextAlignment = alignment == .leading ? .leading : .center
        return VStack(alignment: alignment, spacing: 4) {
            if actions.updateAlias != nil, isStoredLocally, !peer.isUlcpDevice {
                // Emptied, it goes back to the name the node advertises
                // for itself, which is what having no name of our own
                // means.
                TextField(text: $nameDraft) {
                    Text(verbatim: advertisedName)
                }
                .font(.title.bold())
                .multilineTextAlignment(textAlignment)
                .textInputAutocapitalization(.words)
                .autocorrectionDisabled()
                .submitLabel(.done)
                .focused($isNamingFocused)
                .onSubmit { Task { await saveName() } }
                .onChange(of: isNamingFocused) { _, focused in
                    if !focused { Task { await saveName() } }
                }
                // Sitting there, this is a label and reads like one—the
                // advertised name in full strength, not the gray of a
                // field waiting to be filled. The gray placeholder
                // beneath is uncovered only once editing starts, where it
                // means "nothing set".
                .overlay(alignment: Alignment(horizontal: alignment, vertical: .center)) {
                    if !isNamingFocused, nameDraft.isEmpty {
                        Text(verbatim: advertisedName)
                            .font(.title.bold())
                            .foregroundStyle(.primary)
                            .allowsHitTesting(false)
                    }
                }
                .accessibilityIdentifier("peer.name")
            } else {
                Text(verbatim: displayedName)
                    .font(.title.bold())
                    .multilineTextAlignment(textAlignment)
            }
            if let subtitle {
                Text(verbatim: subtitle)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(textAlignment)
            }
        }
    }

    /// What the node is, and the name it gives itself when this phone calls
    /// it something else: "Chat · “Ridge Medic”".
    private var subtitle: String? {
        if peer.isUlcpDevice {
            return String(localized: "Companion radio", comment: "Under the name of the companion radio's own identity.")
        }
        let role = peer.role == .unknown ? nil : peer.role.label
        let hidden = currentAlias != nil ? peer.advertisedName : nil
        switch (role, hidden) {
        case let (role?, name?) where name != currentAlias:
            return String(
                localized: "\(role) · “\(name)”",
                comment: "Under a renamed node's name: its role, then the name it advertises for itself."
            )
        case let (nil, name?) where name != currentAlias:
            return String(
                localized: "“\(name)”",
                comment: "Under a renamed node's name: the name it advertises for itself."
            )
        default:
            return role
        }
    }

    private var displayedName: String {
        currentAlias ?? advertisedName
    }

    /// What the node calls itself, for a phone that has not renamed it.
    private var advertisedName: String {
        peer.advertisedName
            ?? (peer.isUlcpDevice
                ? String(localized: "Companion radio", comment: "Name of the companion radio's own identity, when it advertises none.")
                : peer.identity.hint.text)
    }

    // MARK: Verbs

    private var verbs: [PeerVerb] {
        var availability = PeerVerb.Availability(actions)
        // A conversation is kept with a node the phone has a row for.
        availability.message = availability.message && isStoredLocally
        return PeerVerb.offered(for: peer, availability: availability)
    }

    private func isBusy(_ verb: PeerVerb) -> Bool {
        switch verb {
        case .identify: isRefreshingIdentity
        case .message: isOpeningConversation
        default: false
        }
    }

    private func perform(_ verb: PeerVerb) {
        switch verb {
        case .identify:
            Task { await refreshIdentity() }
        case .message:
            if let returnToConversation {
                returnToConversation()
            } else {
                Task { await openConversation() }
            }
        case .ping:
            showsPing = true
        case .neighbors:
            destination = .neighbors
        case .manage:
            destination = .manage
        }
    }

    /// A node heard of but not kept: a link opened, a hint looked up.
    private var offersAddToPeers: Bool {
        !peer.isSaved && !peer.isUlcpDevice && isStoredLocally && actions.promoteToSaved != nil
    }

    /// Beside a conversation, Message would only open the transcript
    /// already on screen.
    private var inspectorVerbs: [PeerVerb] {
        verbs.filter { $0 != .message }
    }

    /// The verbs as tiles, with Share among them where the page has no bar
    /// of its own to carry it.
    private func verbTiles(_ verbs: [PeerVerb], sharing: Bool = false) -> some View {
        ActionTileRow {
            ForEach(verbs, id: \.self) { verb in
                ActionTile(
                    title: verb.title,
                    systemImage: verb.systemImage,
                    isBusy: isBusy(verb)
                ) {
                    perform(verb)
                }
                .accessibilityIdentifier(verb.accessibilityIdentifier)
            }
            if sharing {
                ActionTile(
                    title: LocalizedStringResource("Share", comment: "Tile: show a node's link and code to pass on. Keep short."),
                    systemImage: "square.and.arrow.up"
                ) {
                    showsShare = true
                }
                .accessibilityIdentifier("peer.tile.share")
            }
        }
    }

    private var addToPeersButton: some View {
        Button {
            Task { await addToPeers() }
        } label: {
            Label {
                Text("Add to Peers", comment: "Button: save a node this phone has only heard of.")
            } icon: {
                Image(systemName: "person.crop.circle.badge.plus")
            }
            // A list row tints a label's icon with the accent
            // color, the button's own fill, which hides it.
            .foregroundStyle(.white)
            .font(.headline)
            .frame(maxWidth: .infinity, minHeight: 34)
        }
        .buttonStyle(.borderedProminent)
        .accessibilityIdentifier("peer.addToPeers")
    }

    private var glanceStrip: some View {
        PeerGlanceStrip(
            lastHeard: peer.lastHeard,
            routeText: RoutePresentation.briefText(route),
            distance: distance,
            openRoute: route == nil ? nil : { destination = .route }
        )
    }

    private func mapCard(_ node: MapNode, height: CGFloat = PeerMapCard.defaultHeight) -> some View {
        PeerMapCard(
            node: node,
            reportedAt: peer.advertisedIdentityReceivedAt,
            open: showOnMap.map { show in { show(peer) } },
            height: height
        )
    }

    /// Whether the menu bar's Peer menu acts on this page. Not beside a
    /// conversation, where the menu bar belongs to the transcript; not
    /// under another page; and not while this page presents something of
    /// its own, which a sheet does not count as leaving—a second sheet
    /// asked for then would be refused and come up later, unasked.
    private var answersMenuBar: Bool {
        layout != .inspector && isInFront
            && !showsPing && !showsShare
            && !showsClearDialog && !showsRemovalDialog && failure == nil
    }

    /// What the menu bar's Peer menu does to this page.
    private var commands: PeerCommandActions {
        let offered = verbs
        let ping = offered.contains(.ping)
        let manage = offered.contains(.manage)
        var commands = PeerCommandActions(
            key: [AnyHashable(peer.identity.canonicalAddress), AnyHashable(ping), AnyHashable(manage)],
            share: { showsShare = true }
        )
        if ping {
            commands.ping = { showsPing = true }
        }
        if manage {
            commands.manage = { destination = .manage }
        }
        return commands
    }

    // MARK: Route

    /// The route to draw as a path, once it has been read and there is a
    /// mesh session to have read it from.
    private var shownRoute: PeerRoute? {
        guard let route, route.kind != .unavailable else { return nil }
        return route
    }

    private func routeHeader(_ route: PeerRoute) -> some View {
        HStack {
            Text("Route", comment: "Section header on a peer page: the path this phone reaches the node by. A noun.")
            Spacer()
            if let hops = route.hopCount, !route.isDirect {
                Text(verbatim: RoutePresentation.hopsText(Int(hops)))
            }
        }
    }

    private func routeRail(_ route: PeerRoute) -> some View {
        RoutePathRail(
            route: route,
            peer: peer,
            radioName: radioSnapshot.name,
            knownPeers: actions.knownPeers,
            open: { destination = .node($0) },
            identifyRepeater: actions.identifyRepeater
        )
        .accessibilityIdentifier("peer.route")
    }

    // MARK: Sections

    // Each section's rows are built apart from the section, so the list
    // and the wide layout's cards hold the same rows.

    private var offersMessageNotifications: Bool {
        conversation != nil && actions.setConversationNotifications != nil
    }

    /// A one-shot watch, offered wherever a row exists to hold it—transient
    /// nodes included, since a node heard once and not saved is exactly the
    /// kind one waits to hear again. Not the attached radio.
    private var offersWatch: Bool {
        actions.setNotifyWhenHeard != nil && isStoredLocally && !peer.isUlcpDevice
    }

    private var offersNotifications: Bool {
        offersMessageNotifications || offersWatch
    }

    @ViewBuilder
    private var notificationsSection: some View {
        if offersNotifications {
            Section {
                notificationRows
            } header: {
                notificationsHeader
            }
        }
    }

    private var notificationsHeader: some View {
        Text("Notifications", comment: "Section header on a peer page.")
    }

    @ViewBuilder
    private var notificationRows: some View {
        if offersMessageNotifications, let conversation {
            Toggle(isOn: Binding(
                get: { pendingConversationNotifications ?? conversation.notificationsEnabled },
                set: { enabled in
                    pendingConversationNotifications = enabled
                    Task {
                        await $failure.attempt(Self.notChangedTitle) {
                            try await actions.setConversationNotifications?(conversation, enabled)
                        }
                        // The lists have reloaded by now, so hand the
                        // switch back to them—including when the write
                        // failed and the old value is the answer.
                        pendingConversationNotifications = nil
                    }
                }
            )) {
                Text("Messages", comment: "Switch: notify for this node's messages.")
            }
            .accessibilityIdentifier("peer.notify.messages")
        }
        if offersWatch {
            Toggle(isOn: Binding(
                get: { pendingWatch ?? peer.notifyWhenHeard },
                set: { newValue in
                    pendingWatch = newValue
                    Task {
                        let armed = await $failure.attempt(Self.notChangedTitle) {
                            try await actions.setNotifyWhenHeard?(peer, newValue)
                        }
                        if !armed { pendingWatch = nil }
                    }
                }
            )) {
                Text("Next Time Heard", comment: "Switch: notify once, the next time anything is heard from this node.")
            }
            .accessibilityIdentifier("peer.notify.nextHeard")
        }
    }

    /// The standing preference and the live session, side by side. Only for
    /// a saved peer that can carry messages.
    private var offersPfs: Bool {
        actions.setAutoPfs != nil && peer.isSaved && isStoredLocally && !peer.isUlcpDevice
            && verbs.contains(.message)
    }

    @ViewBuilder
    private var pfsSection: some View {
        if offersPfs {
            Section {
                pfsRows
            }
        }
    }

    @ViewBuilder
    private var pfsRows: some View {
        Toggle(isOn: Binding(
            get: { pendingAutoPfs ?? peer.autoPfs },
            set: { enabled in
                pendingAutoPfs = enabled
                Task {
                    let changed = await $failure.attempt(Self.notChangedTitle) {
                        try await actions.setAutoPfs?(peer, enabled)
                    }
                    if !changed { pendingAutoPfs = nil }
                }
            }
        )) {
            Text("Automatic PFS", comment: "Switch: send every message to this peer under PFS. PFS is an acronym and is not translated.")
        }
        .accessibilityIdentifier("peer.autoPfs")
        Button {
            destination = .pfs
        } label: {
            HStack {
                Text("PFS Session", comment: "Row label: the live PFS session with this peer. PFS is an acronym and is not translated.")
                    .foregroundStyle(.primary)
                Spacer()
                PfsPresentation.status(actions.pfsSessions[peer.identity.canonicalAddress]?.phase ?? .none)
                    .foregroundStyle(.secondary)
                Image(systemName: "chevron.forward")
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(.tertiary)
            }
            .contentShape(Rectangle())
        }
        .accessibilityIdentifier("peer.pfsSession")
    }

    private var aboutSection: some View {
        Section {
            aboutRows
        } header: {
            aboutHeader
        }
    }

    private var aboutHeader: some View {
        Text("About", comment: "Section header on a peer page.")
    }

    @ViewBuilder
    private var aboutRows: some View {
        CanonicalAddressView(address: peer.identity.canonicalAddress)
        if let capabilities = peer.advertisedCapabilities, !capabilities.isEmpty {
            LabeledContent {
                Text(verbatim: capabilities.listText)
                    .multilineTextAlignment(.trailing)
            } label: {
                Text("Capabilities", comment: "Row label: what a node advertises it can do.")
            }
            .accessibilityIdentifier("peer.capabilities")
        }
        if !peer.isUlcpDevice {
            advertisedRow
        }
        if let identity = peer.advertisedIdentity, !peer.advertisedIdentityIsAttributable {
            AdvertisedIdentityWarning(identity: identity)
        }
        if peer.isUlcpDevice {
            LabeledContent {
                Text(verbatim: radioSnapshot.name ?? "—")
            } label: {
                Text("Radio", comment: "Row label: the companion radio this identity belongs to.")
            }
        }
    }

    /// When the node last told this phone who it is, and the way to ask
    /// again.
    private var advertisedRow: some View {
        LabeledContent {
            HStack(spacing: 12) {
                if let receivedAt = peer.advertisedIdentityReceivedAt {
                    AgeText(since: receivedAt)
                } else if peer.advertisedIdentity != nil {
                    Text("Imported", comment: "Advertised row value: the identity came from a link or QR code, not the air.")
                } else {
                    Text("Never", comment: "Advertised row value: the node has not said who it is.")
                }
                if actions.fetchIdentity != nil, !peer.isUlcpDevice {
                    if isRefreshingIdentity {
                        ProgressView()
                            .accessibilityLabel(Text("Waiting for a reply", comment: "VoiceOver label for a request in flight."))
                    } else {
                        Button {
                            Task { await refreshIdentity() }
                        } label: {
                            Image(systemName: "arrow.clockwise")
                                .accessibilityLabel(Text("Ask Again", comment: "VoiceOver label: ask a node for its identity again."))
                        }
                        .buttonStyle(.borderless)
                        .disabled(isSendingIdentityRequest)
                        .accessibilityIdentifier("peer.advertised.refresh")
                    }
                }
            }
        } label: {
            Text("Advertised", comment: "Row label: when the node last said who it is.")
        }
    }

    private var offersClear: Bool {
        conversation != nil
    }

    /// Removal is offered for any stored node except the radio's own, whose
    /// release path is Forget Radio in Settings.
    private var offersRemoval: Bool {
        isStoredLocally && !peer.isUlcpDevice && peer.isSaved
            && (actions.demoteToTransient != nil || actions.deletePeer != nil)
    }

    private var offersDestructive: Bool {
        offersClear || offersRemoval
    }

    @ViewBuilder
    private var destructiveSection: some View {
        if offersDestructive {
            Section {
                destructiveRows
            }
        }
    }

    @ViewBuilder
    private var destructiveRows: some View {
        if offersClear {
            Button(role: .destructive) {
                showsClearDialog = true
            } label: {
                Label {
                    Text("Clear Messages…", comment: "Button: erase this node's conversation history.")
                } icon: {
                    Image(systemName: "trash")
                }
            }
            .disabled(messageCount == 0)
            .accessibilityIdentifier("peer.clearMessages")
            .confirmationDialog(
                Text("Clear All Messages?", comment: "Confirmation title."),
                isPresented: $showsClearDialog,
                titleVisibility: .visible
            ) {
                Button(role: .destructive) {
                    Task { await clearMessages() }
                } label: {
                    Text("Clear \(messageCount ?? 0) Messages", comment: "Confirms erasing a conversation. Has plural variants.")
                }
                Button(role: .cancel) {} label: { Text("Cancel", comment: "Cancels a confirmation.") }
            } message: {
                Text("Erased from this phone only. \(displayedName) keeps their copy.", comment: "Confirmation message for clearing a conversation. The placeholder is the node's name.")
            }
        }
        if offersRemoval {
            Button(role: .destructive) {
                showsRemovalDialog = true
            } label: {
                Label {
                    Text("Remove Peer…", comment: "Button: take this node off the Peers list or delete it.")
                } icon: {
                    Image(systemName: "minus.circle")
                }
            }
            .accessibilityIdentifier("peer.remove")
            .confirmationDialog(
                Text("Remove \(displayedName)?", comment: "Confirmation title. The placeholder is the node's name."),
                isPresented: $showsRemovalDialog,
                titleVisibility: .visible
            ) {
                removalButtons
            } message: {
                if conversation != nil {
                    Text("Removing keeps the conversation. Deleting erases it too.", comment: "Confirmation message for removing a node that has a conversation.")
                } else {
                    Text("Nothing is sent to the node.", comment: "Confirmation message for deleting a node.")
                }
            }
        }
    }

    @ViewBuilder
    private var removalButtons: some View {
        if conversation != nil {
            if actions.demoteToTransient != nil {
                Button {
                    Task {
                        await $failure.attempt(String(localized: "Peer Not Removed", comment: "Alert title.")) {
                            try await actions.demoteToTransient?(peer)
                        }
                    }
                } label: {
                    Text("Remove Peer", comment: "Confirms taking a node off the Peers list, keeping its conversation.")
                }
            }
            if actions.deletePeerAndConversation != nil {
                Button(role: .destructive) {
                    Task { await deleteAndDismiss(actions.deletePeerAndConversation) }
                } label: {
                    Text("Delete Peer and Conversation", comment: "Confirms deleting a node and its messages.")
                }
            }
        } else if actions.deletePeer != nil {
            Button(role: .destructive) {
                Task { await deleteAndDismiss(actions.deletePeer) }
            } label: {
                Text("Delete Peer", comment: "Confirms deleting a node.")
            }
        }
        Button(role: .cancel) {} label: { Text("Cancel", comment: "Cancels a confirmation.") }
    }

    @ToolbarContentBuilder
    private var toolbar: some ToolbarContent {
        ToolbarItemGroup(placement: .topBarTrailing) {
            if actions.setFavorite != nil, isStoredLocally, peer.isSaved, !peer.isUlcpDevice {
                Button {
                    toggleFavorite()
                } label: {
                    Image(systemName: currentFavorite ? "star.fill" : "star")
                }
                .accessibilityLabel(Text("Favorite", comment: "VoiceOver label for the favorite star."))
                .accessibilityValue(currentFavorite
                    ? Text("On", comment: "VoiceOver value of a switch-like control.")
                    : Text("Off", comment: "VoiceOver value of a switch-like control."))
                .accessibilityIdentifier("peer.favorite")
            }
            Button {
                showsShare = true
            } label: {
                Image(systemName: "square.and.arrow.up")
            }
            .accessibilityLabel(Text("Share", comment: "VoiceOver label for the button that shares a node's link."))
            .accessibilityIdentifier("peer.share")
        }
    }

    // MARK: Destinations

    @ViewBuilder
    private func destinationView(_ destination: PeerPageDestination) -> some View {
        switch destination {
        case let .conversation(opened):
            if let conversation = binding(for: opened.id) {
                ConversationThreadView(
                    conversation: conversation,
                    radioSnapshot: radioSnapshot,
                    messageActions: messageActions,
                    peerActions: actions,
                    conversations: $conversations,
                    // Direct chats only, which is all this view holds.
                    unreadElsewhere: conversations
                        .filter { $0.id != opened.id }
                        .reduce(0) { $0 + $1.unreadCount }
                )
            }
        case .route:
            RouteScreen(
                peer: peer,
                actions: actions,
                radioName: radioSnapshot.name,
                browsing: peerBrowsing,
                onRouteChanged: { Task { await loadRoute() } }
            )
        case .neighbors:
            PeerRepeatersScreen(peer: peer, actions: actions, browsing: peerBrowsing)
        case .pfs:
            PfsSessionView(peer: peer, actions: actions, canAct: radioSnapshot.carriesThisPhone)
        case .manage:
            if let manageDevice = actions.manageDevice {
                // A node that does not advertise as a repeater has no
                // Neighbors tile, and may still answer its administrators.
                ManageDeviceScreen(
                    browsing: peerBrowsing,
                    neighbors: actions.loadPeerRepeaters == nil ? nil
                        : AnyView(PeerRepeatersScreen(peer: peer, actions: actions, browsing: peerBrowsing))
                ) { [peer] in try await manageDevice(peer) }
            }
        case let .node(other):
            peerBrowsing.open(other)
        }
    }

    /// How a screen opened from here opens another node: by pushing this
    /// same page for it, laid out for where it lands rather than for this
    /// page. A screen opened from here may push from a sheet of its own,
    /// as Ping does, which is narrow even when this page is wide. Beside a
    /// conversation every push stays in the narrow inspector column.
    private var peerBrowsing: RemotePeerBrowsing {
        let allowsWide = layout != .inspector
        return RemotePeerBrowsing(knownPeers: actions.knownPeers) { peer in
            AnyView(
                PushedPeerPage(
                    peer: peer,
                    radioSnapshot: $radioSnapshot,
                    conversations: $conversations,
                    actions: actions,
                    messageActions: messageActions,
                    allowsWide: allowsWide
                )
            )
        }
    }

    // MARK: State

    /// Whether this node has a stored row at all. The page can be opened on
    /// a synthetic summary—a device being set up, the radio's own identity
    /// before it is recorded—and those have nothing to name, message,
    /// favorite or remove.
    private var isStoredLocally: Bool {
        actions.knownPeers.contains {
            $0.identity.canonicalAddress == pushedPeer.identity.canonicalAddress
        }
    }

    private var conversation: DirectConversationSummary? {
        conversations.first {
            $0.peer.identity.canonicalAddress == peer.identity.canonicalAddress
        }
    }

    /// The node as the Map tab draws it, when it has said where it is.
    private var mapNode: MapNode? {
        actions.mapNodes.first {
            $0.reportedBy == nil && $0.peer?.identity.canonicalAddress == peer.identity.canonicalAddress
        }
    }

    /// Where the node says it is. The radio's own identity is left out: it
    /// is this phone's position, not a peer's.
    private var location: PeerLocation? {
        guard !peer.isUlcpDevice,
              let identity = peer.advertisedIdentity,
              let latitude = identity.latitude,
              let longitude = identity.longitude
        else { return nil }
        return PeerLocation(
            latitude: latitude,
            longitude: longitude,
            cellMeters: identity.locationPrecision.flatMap { LocationPresentation.cellMeters(precisionBytes: $0) }
        )
    }

    // MARK: Actions

    /// The title of a failed switch or star.
    private static var notChangedTitle: String {
        String(localized: "Not Changed", comment: "Alert title: a setting on a peer or conversation could not be changed.")
    }


    private func addToPeers() async {
        await $failure.attempt(String(localized: "Peer Not Saved", comment: "Alert title.")) {
            try await actions.promoteToSaved?(peer)
        }
    }

    private func toggleFavorite() {
        let newValue = !currentFavorite
        currentFavorite = newValue
        Task {
            let changed = await $failure.attempt(Self.notChangedTitle) {
                try await actions.setFavorite?(peer, newValue)
            }
            if !changed { currentFavorite = !newValue }
        }
    }

    /// Store what is in the name field, blank meaning no name of our own.
    ///
    /// Called on every commit—submitting and leaving the field both—so
    /// it returns early when nothing moved rather than writing the same
    /// name back each time the field loses focus.
    private func saveName() async {
        guard let updateAlias = actions.updateAlias else { return }
        let trimmed = nameDraft.trimmingCharacters(in: .whitespacesAndNewlines)
        let newAlias = trimmed.isEmpty ? nil : trimmed
        guard newAlias != currentAlias else { return }
        let saved = await $failure.attempt(String(localized: "Name Not Saved", comment: "Alert title.")) {
            try await updateAlias(peer, newAlias)
        }
        if saved {
            currentAlias = newAlias
            nameDraft = newAlias ?? ""
        } else {
            // Put the field back to what the peer is actually called, so it
            // does not go on showing a name nothing stored.
            nameDraft = currentAlias ?? ""
        }
    }

    /// A peer page only ever opens a direct transcript, so the shared
    /// thread view's conversation binding is wrapped here rather than the
    /// page carrying the mixed list.
    private func binding(for conversationID: Int64) -> Binding<ConversationListItem>? {
        guard let fallback = conversations.first(where: { $0.id == conversationID }) else { return nil }
        return Binding(
            get: {
                .direct(conversations.first(where: { $0.id == conversationID }) ?? fallback)
            },
            set: { updated in
                guard case let .direct(conversation) = updated,
                      let index = conversations.firstIndex(where: { $0.id == conversationID })
                else { return }
                conversations[index] = conversation
            }
        )
    }

    private func openConversation() async {
        guard let startConversation = actions.startConversation, !isOpeningConversation else { return }
        isOpeningConversation = true
        defer { isOpeningConversation = false }
        do {
            destination = .conversation(try await startConversation(peer))
        } catch {
            failure = FailureNotice(
                String(localized: "Conversation Unavailable", comment: "Alert title."),
                error
            )
        }
    }

    /// Ask the node who it is. The answer lands in the page on its own, so
    /// all this shows is that a request is outstanding.
    private func refreshIdentity() async {
        guard let fetchIdentity = actions.fetchIdentity, !isRefreshingIdentity, !isSendingIdentityRequest else { return }
        // Held until the radio has it, so a second tap meanwhile does not
        // become a second request on the air.
        isSendingIdentityRequest = true
        defer { isSendingIdentityRequest = false }
        let sent = await $failure.attempt(String(localized: "Not Sent", comment: "Alert title: a request could not go out.")) {
            try await fetchIdentity(peer)
        }
        if sent { isRefreshingIdentity = true }
    }

    private func loadRoute() async {
        // No wired-up reader is itself an answer: nothing can be asked.
        guard let loadRoute = actions.loadRoute else {
            route = .unavailable
            return
        }
        route = await loadRoute(peer)
    }

    /// How far the node is: from this phone when location access was already
    /// granted, else from the companion radio's own fix, else unknown.
    private func measureDistance() async {
        guard location != nil, let identity = peer.advertisedIdentity else {
            distance = nil
            return
        }
        if let reading = await readPhonePositionIfAuthorized?() {
            distance = PeerDistance(
                from: (reading.coordinate.latitude, reading.coordinate.longitude, nil),
                to: identity
            )
        } else if let radio = MapSelfPosition(radioPosition: radioSnapshot.position) {
            distance = PeerDistance(from: (radio.latitude, radio.longitude, radio.cellMeters), to: identity)
        } else {
            distance = nil
        }
    }

    private func clearMessages() async {
        guard let conversation else { return }
        await $failure.attempt(ChatMessageActions.messagesNotClearedTitle) {
            try await messageActions.clearMessages(conversation.conversationAddress)
        }
        messageCount = await messageActions.countMessages(conversation.conversationAddress)
    }

    private func deleteAndDismiss(_ action: ((PeerSummary) async throws -> Void)?) async {
        guard let action else { return }
        let deleted = await $failure.attempt(String(localized: "Peer Not Deleted", comment: "Alert title.")) {
            try await action(peer)
        }
        if deleted { dismiss() }
    }
}

/// Where a peer page navigates to.
enum PeerPageDestination: Hashable {
    case conversation(DirectConversationSummary)
    case route
    case neighbors
    case pfs
    case manage
    /// Another node, opened from the route drawn on the page.
    case node(PeerSummary)
}

/// A node's reported cell.
private struct PeerLocation: Hashable {
    let latitude: Double
    let longitude: Double
    let cellMeters: Double?
}

/// What the page watches to decide the cached route needs re-reading: the
/// peer it is showing, and the last time anything was heard from them.
private struct RouteRefreshKey: Hashable {
    let address: String
    let lastHeard: Date?
}

/// What the distance is measured between.
private struct DistanceKey: Equatable {
    let peer: PeerLocation?
    let radio: RadioPosition?
}

/// How a peer page is laid out.
enum PeerPageLayout {
    /// One column, as on iPhone.
    case list
    /// Sections side by side, where the width is regular.
    case wide
    /// The page's first part, beside a conversation, with a way to the rest.
    case inspector
}

/// A node's page pushed from another, choosing its layout from the width
/// where it lands: the presenting page cannot know whether that is its own
/// column or a form sheet one of its screens put up.
private struct PushedPeerPage: View {
    let peer: PeerSummary
    @Binding var radioSnapshot: RadioSnapshot
    @Binding var conversations: [DirectConversationSummary]
    let actions: PeerActions
    let messageActions: ChatMessageActions
    /// False beside a conversation, where the column stays narrow whatever
    /// the window's width.
    let allowsWide: Bool
    @Environment(\.horizontalSizeClass) private var sizeClass

    var body: some View {
        PeerDetailView(
            peer: peer,
            radioSnapshot: $radioSnapshot,
            conversations: $conversations,
            actions: actions,
            messageActions: messageActions,
            layout: allowsWide && sizeClass == .regular ? .wide : .list
        )
    }
}
