import SwiftUI
import UMSHMobileCore

/// The app's interface: tabs, sheets, and navigation over a running
/// ``AppRuntime``.
///
/// Everything with a lifetime longer than a screen—the store, the identity,
/// the mesh session, the radio streams—belongs to the runtime, which the
/// app delegate owns and starts at launch. This view reads it, hands its
/// operations to the feature views as the closure bundles they already take,
/// and holds only what is genuinely about what is on screen right now.
@MainActor
struct AppRootView: View {
    /// The pipeline this interface shows. `@Bindable` so the child views
    /// that mutate a summary in place still get the Bindings they take.
    @Bindable var runtime: AppRuntime

    @Environment(\.horizontalSizeClass) private var sizeClass
    @State private var selectedTab: AppTab = .conversations
    /// Where the map is and what it has open. Held here because the map view
    /// is built afresh each time it comes back into view at regular width.
    @State private var mapPlace = MapPlace()
    /// What the window's title names, claimed by what is on screen.
    @State private var windowTitle = WindowTitle()
    /// The conversation beside the list where the width is regular, by
    /// list item id. Compact width pushes instead and leaves this alone.
    @State private var chatSelection: String?
    /// The node beside the Peers list where the width is regular.
    @State private var peerSelection: Int64?
    /// The Settings page beside the overview where the width is regular.
    @State private var settingsSelection: SettingsPage?
    /// Bumped each time something asks Settings for a page, so asking again
    /// for the page already shown brings it back from whatever it pushed.
    @State private var settingsPageRequest = 0
    /// Bumped when a node is opened from elsewhere; see `PeersView`.
    @State private var peerPageRequest = 0
    /// New Message or New Group Chat, asked for from the menu bar or the
    /// Chats toolbar.
    @State private var newConversationSheet: NewConversationSheet?
    /// Whether the Chats search field is active, so the menu bar can start a
    /// search.
    @State private var searchesChats = false
    @State private var showsRadioDetail = false
    @State private var showsDiscovery = false
    /// A node the Map tab has been asked to fly to, by its row.
    @State private var mapFocus: Int64?
    /// Where the Discover sheet's next ask is aimed. Held here because the
    /// sheet lives here, and because a peer page deep-linking into an already
    /// open sheet has to be able to re-aim it.
    @State private var discoveryVantage: SolicitVantage?
    @State private var openedConversation: DirectConversationSummary?
    @State private var openedGroupConversation: GroupConversationSummary?
    /// A node the Peers tab has been asked to show, from a notification about
    /// the node itself rather than anything it said.
    @State private var openedPeer: PeerSummary?
    /// A node link, tapped or scanned, until its node has been looked up.
    @State private var incomingPeerLink: IncomingPeerLink?
    /// The node a link named, on its own sheet over whatever was showing.
    @State private var linkedPeer: PeerSummary?
    /// Discover, asked for from the linked node's sheet and opened once that
    /// sheet is down: this view presents both, and only one at a time.
    @State private var pendingLinkedDiscovery: PendingDiscovery?
    @State private var incomingPeerImport: IncomingPeerImport?
    @State private var pendingPeerImport: PendingPeerImport?
    @State private var incomingGroupImport: IncomingGroupImport?
    /// A tapped notification, until bootstrap is done and it can be opened.
    @State private var incomingNotificationTap: IncomingNotificationTap?
    /// This window's scene session, which notification taps are routed by.
    @State private var sceneSessionID: String?
    /// The Requests screen is open over the chat list.
    @State private var showsRequests = false
    /// Read here as well as in the runtime: this is the control the Settings
    /// screen binds to, while the runtime is what acts on it.
    @AppStorage("phone.discoverable") private var phoneDiscoverable = true

    private var notificationService: ChatNotificationService { .shared }

    /// The runtime's group operations with the one navigating action
    /// filled in, since where a group's conversation opens is this view's
    /// business rather than the pipeline's.
    private var groupManagementActions: GroupActions {
        runtime.groupActions { conversation in
            openedGroupConversation = conversation
            selectedTab = .conversations
        }
    }

    /// Add Peer's other ways in. The peer lookup reads the runtime's live
    /// list when a code is scanned, not the list this view last drew.
    private var addPeerOtherWays: AddPeerOtherWays {
        AddPeerOtherWays(
            localIdentity: runtime.localIdentity,
            advertisedName: runtime.advertisedName,
            identityShareURI: runtime.identityShareURI,
            peer: { [runtime] address in
                runtime.peers.first { $0.identity.canonicalAddress == address }
            },
            groupActions: groupManagementActions
        )
    }

    var body: some View {
        if let applicationStoreError = runtime.applicationStoreError {
            // Deliberately replaces the whole interface rather than banner-ing
            // over it. Without a store the conversation and peer lists render
            // empty and every save silently fails, so anything that still looks
            // like the normal app is actively telling the user their data is
            // gone. It is not; it is unread.
            StorageUnavailableView(error: applicationStoreError)
        } else {
            mainInterface
                .safeAreaInset(edge: .top) {
                    if let error = runtime.stateLoadError {
                        OperationFailureView(error: error, retry: runtime.retryStateLoad)
                            .padding()
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(.bar)
                    }
                }
                .failureAlert($runtime.failureNotice)
        }
    }

    /// Whether launch bootstrap has yet to finish. It ends only once the
    /// identity is unlocked, the mesh session is installed, and the first
    /// store read has published—so a list that is empty while this holds
    /// has not been read yet, rather than having nothing in it.
    private var isBootstrapping: Bool { runtime.isLoadingIdentity }

    /// The first-run screen this launch owes, if any.
    ///
    /// Read-derived rather than stored, so it cannot disagree with the two
    /// runtime flags underneath it; writing through it dismisses whichever
    /// screen is up by clearing the flag that raised it. An orphan outranks
    /// onboarding—there is nothing to introduce until it is answered.
    private var firstRunBinding: Binding<FirstRunScreen?> {
        Binding(
            get: {
                if let orphan = runtime.orphanedIdentity {
                    return .recoveredIdentity(orphan)
                }
                if runtime.shouldPresentOnboarding, let identity = runtime.localIdentity {
                    return .onboarding(identity)
                }
                return nil
            },
            set: { screen in
                guard screen == nil else { return }
                runtime.orphanedIdentity = nil
                runtime.shouldPresentOnboarding = false
            }
        )
    }

    /// A section's content: in a navigation stack carrying the radio's
    /// toolbar item, except where the width is regular and the section lays
    /// itself out as a split view, which brings its own stacks and puts the
    /// item on its detail column.
    @ViewBuilder
    private func tabRoot<Content: View>(@ViewBuilder _ content: () -> Content) -> some View {
        if sizeClass == .regular {
            content()
        } else {
            NavigationStack {
                content()
                    .radioToolbar()
            }
        }
    }

    /// What the menu bar can do in this window.
    ///
    /// Nothing, while something is up over the tabs: a sheet asked for under
    /// another is refused and comes up later, unasked, and a tab switched
    /// under one changes what the reader returns to.
    private var appCommands: AppCommandActions {
        AppCommandActions(
            selectTab: { tab in
                guard !windowPresents() else { return }
                selectedTab = tab
            },
            newMessage: {
                guard !windowPresents() else { return }
                selectedTab = .conversations
                newConversationSheet = .peerImport
            },
            newGroupChat: {
                guard !windowPresents() else { return }
                selectedTab = .conversations
                newConversationSheet = .groupChooser
            },
            showRequests: {
                guard !windowPresents() else { return }
                selectedTab = .conversations
                openedConversation = nil
                openedGroupConversation = nil
                chatSelection = nil
                showsRequests = true
            },
            searchChats: {
                guard !windowPresents() else { return }
                selectedTab = .conversations
                searchesChats = true
            }
        )
    }

    /// Whether this view puts something up over the tabs. The menu bar's
    /// commands are withdrawn while it does.
    private var rootPresents: Bool {
        linkedPeer != nil || incomingGroupImport != nil || incomingPeerImport != nil
            || showsRadioDetail || showsDiscovery || newConversationSheet != nil
            || firstRunBinding.wrappedValue != nil
    }

    /// Whether anything is presented in this window, a tab's own sheets
    /// included, which this view does not hold.
    private func windowPresents() -> Bool {
        guard let sceneSessionID else { return false }
        let scene = UIApplication.shared.connectedScenes.first {
            $0.session.persistentIdentifier == sceneSessionID
        } as? UIWindowScene
        return scene?.windows.contains { $0.rootViewController?.presentedViewController != nil } ?? false
    }

    /// The four sections: tabs where the width is compact. Where it is
    /// regular, the section alone, switched from the control at the top
    /// of its sidebar: a tab bar there takes a band across the top of the
    /// window, and a tab view keeps that band even with its bar hidden.
    ///
    /// At regular width only the section shown exists, so one is built
    /// afresh each time it comes back. What it should come back to is kept
    /// out here or by the scene: its selection, the map's place. Keeping the
    /// others alive behind it instead would leave a hidden transcript
    /// marking messages read.
    @ViewBuilder
    private var sections: some View {
        if sizeClass == .regular {
            Group {
                switch selectedTab {
                case .conversations: chatsSection
                case .peers: peersSection
                case .map: mapSection
                case .settings: settingsSection
                }
            }
            // The new-conversation sheet is held here but presented by
            // Chats, which leaving takes with it.
            .onChange(of: selectedTab) { _, section in
                if section != .conversations { newConversationSheet = nil }
            }
        } else {
            TabView(selection: $selectedTab) {
                Tab(value: AppTab.conversations) {
                    chatsSection
                } label: {
                    Label { Text(AppTab.conversations.title) } icon: { Image(systemName: AppTab.conversations.systemImage) }
                }

                Tab(value: AppTab.peers) {
                    peersSection
                } label: {
                    Label { Text(AppTab.peers.title) } icon: { Image(systemName: AppTab.peers.systemImage) }
                }

                Tab(value: AppTab.map) {
                    mapSection
                } label: {
                    Label { Text(AppTab.map.title) } icon: { Image(systemName: AppTab.map.systemImage) }
                }

                Tab(value: AppTab.settings) {
                    settingsSection
                } label: {
                    Label { Text(AppTab.settings.title) } icon: { Image(systemName: AppTab.settings.systemImage) }
                }
            }
        }
    }

    private var chatsSection: some View {
        tabRoot {
            ConversationsView(
                items: runtime.conversationItems,
                conversations: $runtime.conversations,
                groups: runtime.groups,
                peers: runtime.peers,
                radioSnapshot: runtime.radioSnapshot,
                isLoading: isBootstrapping,
                inspectPeerIdentity: runtime.inspectPeerIdentity,
                savePeer: runtime.savePeer,
                messageActions: runtime.messageActions,
                deleteConversation: runtime.deleteConversation,
                peerActions: runtime.peerActions,
                groupActions: GroupConversationActions(
                    start: runtime.startGroupConversation,
                    conversation: runtime.groupConversation(at:),
                    delete: runtime.deleteGroupConversation,
                    requestMemberIdentity: runtime.requestMemberIdentity,
                    setNotifications: runtime.setGroupNotifications,
                    certifyEmergency: { try runtime.certifyEmergency() }
                ),
                groupManagementActions: groupManagementActions,
                requests: runtime.messageRequests,
                requestActions: runtime.messageRequestActions,
                showsRequests: $showsRequests,
                openedConversation: $openedConversation,
                openedGroupConversation: $openedGroupConversation,
                selection: $chatSelection,
                newConversationSheet: $newConversationSheet,
                searchPresented: $searchesChats
            )
        }
    }

    private var peersSection: some View {
        tabRoot {
            PeersView(
                radioSnapshot: $runtime.radioSnapshot,
                conversations: $runtime.conversations,
                peers: runtime.peers,
                openedPeer: $openedPeer,
                isLoading: isBootstrapping,
                inspectPeerIdentity: runtime.inspectPeerIdentity,
                savePeer: { preview, details, startConversation in
                    try await runtime.savePeer(preview, details: details, startConversation: startConversation)
                },
                openConversation: { conversation in
                    selectedTab = .conversations
                    openedConversation = conversation
                },
                peerActions: runtime.peerActions,
                messageActions: runtime.messageActions,
                discoverPeers: { openDiscovery(nil) },
                contactExchange: runtime.contactExchange,
                addPeerOtherWays: addPeerOtherWays,
                selection: $peerSelection,
                pageRequest: peerPageRequest
            )
        }
    }

    private var mapSection: some View {
        tabRoot {
            NodeMapView(
                radioSnapshot: $runtime.radioSnapshot,
                conversations: $runtime.conversations,
                nodes: runtime.mapNodes,
                isLoading: isBootstrapping,
                peerActions: runtime.peerActions,
                messageActions: runtime.messageActions,
                openPeersList: { selectedTab = .peers },
                openConversation: { conversation in
                    selectedTab = .conversations
                    openedConversation = conversation
                },
                discoverPeers: { openDiscovery(nil) },
                refreshPosition: runtime.refreshRadioPosition,
                focusRequest: $mapFocus,
                place: mapPlace
            )
        }
    }

    private var settingsSection: some View {
        tabRoot {
            SettingsView(
                identity: runtime.localIdentity,
                identityError: runtime.identityError,
                isLoadingIdentity: runtime.isLoadingIdentity,
                createIdentity: runtime.createIdentity,
                advertisedName: runtime.advertisedName,
                saveAdvertisedName: runtime.saveAdvertisedName,
                advertiseIdentity: runtime.advertiseIdentity,
                identityShareURI: runtime.identityShareURI,
                phoneDiscoverable: phoneDiscoverable,
                setPhoneDiscoverable: { enabled in
                    phoneDiscoverable = enabled
                    await runtime.pushPolicy()
                },
                eraseIdentity: runtime.eraseIdentity,
                startOver: runtime.startOver,
                radioSnapshot: $runtime.radioSnapshot,
                connectRadio: runtime.connectRadio,
                reconnectRadio: runtime.reconnectRadio,
                refreshRadio: runtime.refreshRadio,
                disconnectRadio: runtime.disconnectRadio,
                forgetRadio: runtime.forgetRadio,
                factoryResetRadio: runtime.factoryResetRadio,
                rebootRadio: runtime.rebootRadio,
                discoverRadios: runtime.discoverRadios,
                selectRadio: runtime.selectRadio,
                stopDiscovery: runtime.stopRadioDiscovery,
                saveDevicePeer: runtime.saveAdministeredDevice,
                deviceSetupServices: runtime.deviceSetupServices,
                isPeerSaved: { address in
                    runtime.peers.contains { $0.identity.canonicalAddress == address && $0.isSaved }
                },
                peerActions: runtime.peerActions,
                conversations: $runtime.conversations,
                messageActions: runtime.messageActions,
                groups: runtime.groups,
                groupConversations: runtime.groupConversations,
                groupActions: groupManagementActions,
                strandedRadios: runtime.strandedRadios,
                isRevokingStrandedRadios: runtime.isRevokingClaimedRadios,
                retryRevocation: runtime.retryClaimedRadioRevocation,
                seedMessages: runtime.seedGeneratedMessages,
                stagedPeerSendsMessage: runtime.stagedPeerSendsMessage,
                stagedPeerLosesGroupMessage: runtime.stagedPeerLosesGroupMessage,
                stagedPeerReacts: runtime.stagedPeerReacts,
                stagedPeerReplies: runtime.stagedPeerReplies,
                stagedPeerMeets: runtime.stagedPeerMeets,
                stagedPeersBothAsk: runtime.stagedPeersBothAsk,
                stagedDropTransmissions: runtime.stagedDropTransmissions,
                stagedRemoteDevicesReachable: runtime.stagedRemoteDevicesReachable,
                selection: $settingsSelection,
                pageRequest: settingsPageRequest
            )
        }
    }

    private var mainInterface: some View {
        sections
        .background {
            if !rootPresents {
                Color.clear.focusedSceneValue(\.appCommands, appCommands)
            }
        }
        .onOpenURL { url in
            guard url.scheme?.lowercased() == "umsh" else { return }
            let uri = url.absoluteString
            // Group links go to Join Group, sorted by the same rule as a
            // scanned code; everything else stays on the peer path, which
            // also handles unknown forms.
            if ScannedCode.kind(of: uri) == .group {
                incomingGroupImport = IncomingGroupImport(uri: uri)
                selectedTab = .settings
                openSettingsPage(.groups)
            } else {
                incomingPeerLink = IncomingPeerLink(uri: uri)
            }
        }
        // Held while bootstrap runs: a link that launched the app arrives
        // before there is a store to look its node up in.
        .task(id: isBootstrapping ? nil : incomingPeerLink?.id) {
            await openIncomingPeerLink()
        }
        .sheet(item: $linkedPeer, onDismiss: openPendingLinkedDiscovery) { peer in
            NavigationStack {
                PeerDetailView(
                    peer: peer,
                    radioSnapshot: $runtime.radioSnapshot,
                    conversations: $runtime.conversations,
                    actions: runtime.peerActions,
                    messageActions: runtime.messageActions
                )
                .toolbar {
                    ToolbarItem(placement: .confirmationAction) {
                        Button("Done") { linkedPeer = nil }
                    }
                }
            }
            .environment(\.askNearbyIdentities) { vantage in
                pendingLinkedDiscovery = PendingDiscovery(vantage: vantage)
                linkedPeer = nil
            }
            .presentationSizing(.form)
        }
        .sheet(item: $incomingGroupImport) { item in
            NavigationStack {
                GroupJoinView(actions: groupManagementActions, initialInput: item.uri)
            }
            .presentationSizing(.form)
        }
        .sheet(item: $incomingPeerImport, onDismiss: completePendingPeerImport) { item in
            NavigationStack {
                NodeImportView(
                    inspectPeerIdentity: runtime.inspectPeerIdentity,
                    save: { preview, details, startConversation in
                        // Held until onDismiss: see PendingPeerImport.
                        pendingPeerImport = PendingPeerImport(
                            preview: preview,
                            details: details,
                            startConversation: startConversation
                        )
                        incomingPeerImport = nil
                    },
                    initialInput: item.uri
                )
            }
            .presentationSizing(.form)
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
        }
        // Presented here rather than in Peers and Map, which each had their
        // own copy: a peer page deep-linking into it has to reach one sheet,
        // not whichever tab happened to open it.
        .sheet(isPresented: $showsDiscovery) {
            DiscoverPeersView(
                radioSnapshot: $runtime.radioSnapshot,
                conversations: $runtime.conversations,
                peers: runtime.peers,
                peerActions: runtime.peerActions,
                messageActions: runtime.messageActions,
                advertiseIdentity: runtime.advertiseIdentity,
                advertisedName: runtime.advertisedName,
                clearDiscoveredNodes: runtime.clearDiscoveredNodes,
                solicitNearbyIdentities: runtime.solicitNearbyIdentities,
                discoveryWait: runtime.discoveryWait,
                vantage: $discoveryVantage,
                openConversation: { conversation in
                    showsDiscovery = false
                    selectedTab = .conversations
                    openedConversation = conversation
                }
            )
            .presentationSizing(.form)
        }
        // One presentation for both first-run screens rather than two
        // stacked on the same view, which SwiftUI resolves by presenting
        // whichever it likes. They are mutually exclusive anyway: the runtime
        // mints nothing while an orphan is outstanding, so there is no
        // identity for onboarding to introduce until that is answered.
        .firstRunPresentation(item: firstRunBinding) { screen in
            switch screen {
            case let .recoveredIdentity(identity):
                RecoveredIdentityView(
                    identity: identity,
                    keep: runtime.adoptOrphanedIdentity,
                    startFresh: runtime.eraseIdentity
                )
            case let .onboarding(identity):
                OnboardingView(
                    identity: identity,
                    advertisedName: runtime.advertisedName,
                    saveAdvertisedName: runtime.saveAdvertisedName,
                    discoverRadios: runtime.discoverRadios,
                    selectRadio: runtime.selectRadio,
                    stopDiscovery: runtime.stopRadioDiscovery,
                    finish: { runtime.completeOnboarding() }
                )
            }
        }
        // The only stream this view consumes itself: a notification tap is
        // navigation, and navigation is the one thing the runtime has no
        // business doing. Everything else the pipeline listens to is
        // subscribed by the runtime, which outlives this view and every
        // scene it belongs to.
        //
        // Subscribed under this window's scene session, once it is known, so
        // a tap lands in the window the system brings forward for it.
        .background {
            SceneSessionReader { sceneSessionID = $0 }
        }
        .task(id: sceneSessionID) {
            guard let sceneSessionID else { return }
            for await destination in notificationService.navigationRequests(sceneID: sceneSessionID) {
                incomingNotificationTap = IncomingNotificationTap(destination: destination)
            }
        }
        // Held while bootstrap runs, like a link: the tap that launched the
        // app arrives before the core is running to open a conversation.
        .task(id: isBootstrapping ? nil : incomingNotificationTap?.id) {
            await openIncomingNotificationTap()
        }
        .appEnvironment(runtime)
        // The section control at the top of each section's sidebar.
        .environment(\.appSection, $selectedTab)
        .environment(\.windowTitle, windowTitle)
        // What the window shows, or failing that, which section it is in.
        .background {
            WindowSceneTitle(title: windowTitle.current ?? String(localized: selectedTab.title))
        }
        // Any peer page below this can open the Map tab on its node.
        .environment(\.showOnMap, showOnMap)
        // A composer with no radio behind it offers the way to attach one, and
        // the sheet that does it lives here.
        .environment(\.openRadioDetail, openRadioDetails)
        // Any column can carry the radio's toolbar item; this is what it
        // reports and does.
        .environment(
            \.radioToolbarContext,
            RadioToolbarContext(
                snapshot: runtime.radioSnapshot,
                reconnectRadio: runtime.reconnectRadio,
                selectRadio: runtime.selectRadio,
                disconnectRadio: runtime.disconnectRadio,
                openDetails: openRadioDetails
            )
        )
        // Any partial peer page below this—a conversation's inspector—can
        // open the whole page in Peers.
        .environment(\.openPeerPage, openPeerPage)
        // Any peer page below this—in Peers, on the Map, in a transcript's
        // info view—can aim discovery at the node it is showing. The
        // Discover sheet overrides this for its own subtree, so a peer page
        // reached from inside it re-aims that sheet instead.
        .environment(\.askNearbyIdentities, openDiscovery)
    }

    /// Run the import the incoming-URI sheet accepted, now that its
    /// dismissal has revealed whichever list the new row animates into.
    @MainActor
    private func completePendingPeerImport() {
        guard let pending = pendingPeerImport else { return }
        pendingPeerImport = nil
        Task {
            do {
                let conversation = try await runtime.savePeer(
                    pending.preview,
                    details: pending.details,
                    startConversation: pending.startConversation
                )
                if let conversation {
                    selectedTab = .conversations
                    openedConversation = conversation
                }
            } catch {
                runtime.failureNotice = FailureNotice(
                    String(localized: "Peer Not Saved", comment: "Alert title."),
                    error
                )
            }
        }
    }

    /// Open the page for the node a link names.
    ///
    /// A link that does not parse goes to the import sheet instead, which
    /// shows it and says what is wrong with it. This phone's own address
    /// opens Settings, where its identity is.
    @MainActor
    private func openIncomingPeerLink() async {
        // The task runs once on appearing whatever its id, so a nil id alone
        // does not hold the link.
        guard !isBootstrapping, let link = incomingPeerLink else { return }
        let ownAddress = runtime.localIdentity?.publicIdentity.canonicalAddress
        let inspected = await runtime.inspectPeerIdentity(link.uri)
        var recorded: Result<PeerSummary?, any Error> = .success(nil)
        if case let .success(preview) = inspected,
           preview.publicIdentity.canonicalAddress != ownAddress {
            do {
                recorded = .success(try await runtime.peer(forLink: preview))
            } catch {
                recorded = .failure(error)
            }
        }
        // A newer link restarted this task; that one is what was asked for.
        guard !Task.isCancelled else { return }
        incomingPeerLink = nil
        switch inspected {
        case .failure:
            incomingPeerImport = IncomingPeerImport(uri: link.uri)
        case let .success(preview) where preview.publicIdentity.canonicalAddress == ownAddress:
            selectedTab = .settings
            openSettingsPage(.identity)
        case .success:
            switch recorded {
            case let .success(peer):
                linkedPeer = peer
            case let .failure(error):
                runtime.failureNotice = FailureNotice(
                    String(localized: "Link Not Opened", comment: "Alert title: a link to a node could not be opened."),
                    error
                )
            }
        }
    }

    @MainActor
    private func openPendingLinkedDiscovery() {
        guard let pending = pendingLinkedDiscovery else { return }
        pendingLinkedDiscovery = nil
        openDiscovery(pending.vantage)
    }

    /// Fly the Map tab to a node, from wherever its page was open. A sheet
    /// over the tabs would hide the map, so it goes first.
    private func showOnMap(_ peer: PeerSummary) {
        linkedPeer = nil
        showsDiscovery = false
        mapFocus = peer.id
        selectedTab = .map
    }

    /// Open a node's whole page in the Peers tab. A sheet over the tabs
    /// would hide it, so it goes first.
    private func openPeerPage(_ peer: PeerSummary) {
        linkedPeer = nil
        showsDiscovery = false
        selectedTab = .peers
        openedPeer = peer
        peerPageRequest += 1
    }

    /// Show a Settings page beside the list where the width is regular. Where
    /// it is compact, the tab opens on its overview, as it always has.
    private func openSettingsPage(_ page: SettingsPage) {
        guard sizeClass == .regular else { return }
        settingsSelection = page
        settingsPageRequest += 1
    }

    /// Open the whole Companion Radio page: a sheet on iPhone, and on iPad
    /// the Settings page beside its list, where the room is.
    private func openRadioDetails() {
        if sizeClass == .regular {
            linkedPeer = nil
            showsDiscovery = false
            selectedTab = .settings
            openSettingsPage(.radio)
        } else {
            showsRadioDetail = true
        }
    }

    /// Open Discover Peers with its ask aimed at `vantage`—nil for this
    /// phone's own neighborhood.
    private func openDiscovery(_ vantage: SolicitVantage?) {
        discoveryVantage = vantage
        showsDiscovery = true
    }

    @MainActor
    private func openIncomingNotificationTap() async {
        // Held like a link: the task's first run comes on appearing, while
        // bootstrap may still be under way.
        guard !isBootstrapping, let tap = incomingNotificationTap else { return }
        switch tap.destination {
        case let .conversation(address):
            await openConversationFromNotification(conversationAddress: address)
        case let .peer(address):
            await openPeerFromNotification(peerAddress: address)
        case .requests:
            selectedTab = .conversations
            openedConversation = nil
            openedGroupConversation = nil
            chatSelection = nil
            showsRequests = true
        }
        // Cleared only once opened: clearing it changes this task's id, which
        // cancels the task. A newer tap that came meanwhile stays to be opened.
        if incomingNotificationTap?.id == tap.id {
            incomingNotificationTap = nil
        }
    }

    @MainActor
    private func openConversationFromNotification(conversationAddress: String) async {
        selectedTab = .conversations
        if AppRuntime.isGroupAddress(conversationAddress) {
            if runtime.groupConversations.first(where: {
                $0.conversationAddress == conversationAddress
            }) == nil {
                await runtime.reloadApplicationState()
            }
            openedGroupConversation = runtime.groupConversations.first {
                $0.conversationAddress == conversationAddress
            }
            return
        }
        if runtime.conversations.first(where: {
            $0.peer.identity.canonicalAddress == conversationAddress
        }) == nil {
            await runtime.reloadApplicationState()
        }
        openedConversation = runtime.conversations.first {
            $0.peer.identity.canonicalAddress == conversationAddress
        }
    }

    /// A notification about a node itself—one the phone was watching for
    /// has turned up. Where that lands depends on what the node is: a node
    /// that exchanges text messages opens its transcript, empty if need be,
    /// since the reason to arm a watch on one is to say something once it is
    /// reachable. Anything else—a repeater, a sensor, a node that has never
    /// said what it is—opens its page, where every action that does apply
    /// to it is waiting.
    @MainActor
    private func openPeerFromNotification(peerAddress: String) async {
        if runtime.peers.first(where: { $0.identity.canonicalAddress == peerAddress }) == nil {
            await runtime.reloadApplicationState()
        }
        guard let peer = runtime.peers.first(where: {
            $0.identity.canonicalAddress == peerAddress
        }) else { return }
        guard peer.offersTextMessages else {
            selectedTab = .peers
            openedPeer = peer
            peerPageRequest += 1
            return
        }
        selectedTab = .conversations
        if let conversation = runtime.conversations.first(where: {
            $0.peer.identity.canonicalAddress == peerAddress
        }) {
            openedConversation = conversation
            return
        }
        do {
            openedConversation = try await runtime.peerActions.startConversation?(peer)
        } catch {
            runtime.failureNotice = FailureNotice(
                String(localized: "Conversation Unavailable", comment: "Alert title."),
                error
            )
        }
    }

    private struct IncomingPeerLink: Identifiable {
        let id = UUID()
        let uri: String
    }

    private struct IncomingPeerImport: Identifiable {
        let id = UUID()
        let uri: String
    }

    private struct IncomingNotificationTap: Identifiable {
        let id = UUID()
        let destination: ChatNotificationService.Destination
    }

    /// Where a deferred Discover is aimed—nil for this phone's own
    /// neighborhood, which is why it needs a wrapper to be pending at all.
    private struct PendingDiscovery {
        let vantage: SolicitVantage?
    }

    private struct IncomingGroupImport: Identifiable {
        let id = UUID()
        let uri: String
    }
}

extension View {
    /// What every window's conversations and peer pages read, whichever
    /// window they are in: the transcript reader, the composer's state, and
    /// the services a peer page measures with.
    @MainActor
    func appEnvironment(_ runtime: AppRuntime) -> some View {
        self
            // Every path into a transcript gets the same reader—the
            // conversations list, a peer's profile, a notification tap—without
            // each one carrying it as a parameter.
            .environment(\.transcriptLoader, runtime.transcriptLoader)
            .environment(
                \.ownChatName,
                runtime.advertisedName.isEmpty ? String(localized: "You") : runtime.advertisedName
            )
            .environment(\.forwardSecretConversations, runtime.forwardSecretConversations)
            .environment(\.draftAdditions, runtime.draftAdditions)
            .environment(
                \.visibleConversationReporter,
                VisibleConversationReporter(
                    appeared: { [service = ChatNotificationService.shared] address in
                        service.showVisibleConversation(conversationAddress: address)
                    },
                    disappeared: { [service = ChatNotificationService.shared] address in
                        service.hideVisibleConversation(conversationAddress: address)
                    }
                )
            )
            // Any region editor below this—the setup sheet, the remote
            // repeater screen—can ask what covers a place, and read where
            // this phone is to ask about. Both are seams rather than data: the
            // database answers, and nothing it is asked about is stored.
            .environment(\.regionService, runtime.regionService)
            .environment(\.readPhonePosition) { await runtime.locationService.readOnce() }
            // A peer page measures how far away its node is, but never asks for
            // the permission to do it.
            .environment(\.readPhonePositionIfAuthorized) { await runtime.locationService.readOnceIfAuthorized() }
    }
}

#Preview {
    // Never started, and never near the Keychain: a radio-less core over a
    // staged store in memory, with its group keys in memory too.
    AppRootPreview()
}

/// The preview's interface over a staged store, built once the store is.
private struct AppRootPreview: View {
    @State private var runtime: AppRuntime?

    var body: some View {
        Group {
            if let runtime {
                AppRootView(runtime: runtime)
            } else {
                ProgressView()
            }
        }
        .task {
            guard runtime == nil else { return }
            runtime = await Self.makeRuntime()
        }
    }

    private static func makeRuntime() async -> AppRuntime? {
        let vault = MemorySecretVault()
        guard let store = try? SQLiteApplicationStore(path: ":memory:"),
              let opened = try? AppCoreHost.radioLess(over: store, vault: vault),
              let owner = try? MobileIdentity.unlock(secretKey: Data(repeating: 7, count: 32))
                  .publicIdentity()
        else { return nil }
        try? await seedStaging(
            store: store.coreStore,
            vault: vault,
            ownerIdentityId: owner.canonicalAddress,
            nowMs: Date.now.storeMilliseconds
        )
        let runtime = AppRuntime(
            radioConnection: NoRadioConnection(),
            opened: .success(opened)
        )
        runtime.localIdentity = LocalIdentitySnapshot(
            id: owner.canonicalAddress,
            publicIdentity: MeshPublicIdentity(owner)
        )
        await runtime.reloadApplicationState()
        return runtime
    }
}

extension View {
    /// The first-run screens: the whole screen on iPhone, and a form sheet
    /// over the app on iPad and the Mac, where a short form filling the
    /// window reads as a page with nothing on it. By device rather than by
    /// width, so rotating a large iPhone does not re-present it mid-flow.
    func firstRunPresentation<Item: Identifiable, Content: View>(
        item: Binding<Item?>,
        @ViewBuilder content: @escaping (Item) -> Content
    ) -> some View {
        modifier(FirstRunPresentation(item: item, screen: content))
    }
}

private struct FirstRunPresentation<Item: Identifiable, Screen: View>: ViewModifier {
    @Binding var item: Item?
    @ViewBuilder let screen: (Item) -> Screen

    func body(content: Content) -> some View {
        if UIDevice.current.userInterfaceIdiom == .pad {
            content.sheet(item: $item) { item in
                screen(item)
                    .presentationSizing(.form)
                    // Answered, not dismissed: neither screen has a way out
                    // that leaves nothing decided.
                    .interactiveDismissDisabled()
            }
        } else {
            content.fullScreenCover(item: $item, content: screen)
        }
    }
}

/// Which of the two first-run flows is up.
private enum FirstRunScreen: Identifiable {
    /// A key from an install that is gone, waiting to be kept or destroyed.
    case recoveredIdentity(LocalIdentitySnapshot)
    /// A fresh identity that has not been introduced yet.
    case onboarding(LocalIdentitySnapshot)

    var id: String {
        switch self {
        case let .recoveredIdentity(identity): "recovered:\(identity.id)"
        case let .onboarding(identity): "onboarding:\(identity.id)"
        }
    }
}
