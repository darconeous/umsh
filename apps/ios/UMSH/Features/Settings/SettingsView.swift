import SwiftUI
import UMSHMobileCore

struct SettingsView: View {
    let identity: LocalIdentitySnapshot?
    let identityError: IdentityVaultError?
    let isLoadingIdentity: Bool
    let createIdentity: () async -> Void
    var advertisedName: String = ""
    var saveAdvertisedName: (String) async -> AppOperationResult = { _ in .failure(.unavailable("Saving is unavailable.")) }
    var advertiseIdentity: () async throws -> Void = { throw MobileAppError.NotRunning }
    var identityShareURI: (() async -> String)? = nil
    /// Whether this phone answers nearby nodes' identity requests, and the
    /// action that changes it. Absent when no mesh session can exist.
    var phoneDiscoverable: Bool = true
    var setPhoneDiscoverable: ((Bool) async -> Void)? = nil
    /// Destroy the private key and come back as a new node, keeping what is
    /// stored; and the same plus every record on the phone.
    var eraseIdentity: () async -> Void = {}
    var startOver: () async -> Void = {}
    @Binding var radioSnapshot: RadioSnapshot
    let connectRadio: () async -> Void
    let reconnectRadio: () async -> Void
    let refreshRadio: () async -> Void
    let disconnectRadio: () async -> Void
    var forgetRadio: () async -> Void = {}
    var factoryResetRadio: () async throws -> Void = {}
    var rebootRadio: () async throws -> Void = {}
    let discoverRadios: () async -> AsyncStream<[DiscoveredRadio]>
    let selectRadio: (UUID) async throws -> Void
    let stopDiscovery: () async -> Void
    /// Records a device met during setup as an ordinary peer. Absent when
    /// there is no identity or store to record it against.
    var saveDevicePeer: ((MeshPublicIdentity, String?, PeerRole?) async throws -> Void)? = nil
    /// What setting up a device asks of the core. Absent when there is no
    /// core to ask.
    var deviceSetupServices: DeviceSetupServices? = nil
    /// Whether a node address is already in this phone's Peers list.
    var isPeerSaved: (String) -> Bool = { _ in false }
    /// Handed to every peer sheet reachable from Settings so those sheets
    /// match the ones opened from Peers.
    var peerActions: PeerActions = .unavailable
    /// The app's conversation list plus messaging closures, threaded to the
    /// radio identity's peer sheet so its "Message" button opens a working
    /// transcript instead of a blank destination.
    var conversations: Binding<[DirectConversationSummary]> = .constant([])
    var messageActions: ChatMessageActions = .unavailable
    var groups: [GroupSummary] = []
    /// Each group page shows its chat's newest message and clears it.
    var groupConversations: [GroupConversationSummary] = []
    var groupActions: GroupActions = .unavailable
    var strandedRadios: [StoredClaimedRadio] = []
    var isRevokingStrandedRadios = false
    var retryRevocation: () async -> Void = {}

    /// Fills a conversation with generated messages, for exercising the
    /// transcript at a size no test account reaches by hand. Only supplied by
    /// debug builds; the control that calls it only exists there too.
    var seedMessages: ((String, Int) async throws -> Void)? = nil

    /// Has a staged peer message this phone after a short delay, to exercise
    /// notifications end to end—arrival, styling, and the inline reply.
    /// Debug builds only, and meaningful only in staging mode.
    var stagedPeerSendsMessage: ((Bool) -> Void)? = nil
    /// Has a staged peer send three group messages, the middle one lost.
    var stagedPeerLosesGroupMessage: (() -> Void)? = nil
    var stagedPeerReacts: (() -> Void)? = nil
    var stagedPeerReplies: (() -> Void)? = nil
    var stagedPeerMeets: ((Bool) -> Void)? = nil
    var stagedPeersBothAsk: (() -> Void)? = nil
    var stagedDropTransmissions: ((Bool) -> Void)? = nil
    /// Staging only: whether the managed staged repeater is on the air.
    var stagedRemoteDevicesReachable: ((Bool) -> Void)? = nil
    /// The page beside the overview where the width is regular. Owned by
    /// the app root so the radio popover and links can open a page.
    @Binding var selection: SettingsPage?
    /// Bumped by the root each time it asks for a page, so asking again for
    /// the page already shown returns its stack to the page itself.
    var pageRequest: Int = 0

    @Environment(\.regionService) private var regionService
    @Environment(\.horizontalSizeClass) private var sizeClass
    /// Whether the overview has been on screen in the stack since the width
    /// was last regular, so that coming back to it is told apart from
    /// arriving.
    @State private var overviewHasAppeared = false
    /// The page a narrowing window hands to the stack, pushed over the
    /// overview.
    @State private var pushedPage: SettingsPage?
    /// The runtime reads the same key into the core's policy.
    @AppStorage("messages.allowRequests") private var allowsMessageRequests = true
    @State private var showsDeviceSetup = false
    @State private var isSeeding = false
    @State private var failure: FailureNotice?
    #if DEBUG
    /// Read straight from storage, as the announcement schedules above are:
    /// `UMSHApp` reads the same key to decide which store and radio to build,
    /// so a closure round trip would only add a way for the two to disagree.
    @AppStorage("staging.enabled") private var stagingEnabled = false
    @AppStorage("staging.wifiScanOnly") private var stagedWifiScanOnly = false
    @Environment(\.resetStagedData) private var resetStagedData
    @Environment(\.stagedResetFailed) private var stagedResetFailed
    /// Staging only: whether the staged radio is currently dropping everything.
    @State private var dropsTransmissions = false
    /// Staging only: whether the managed staged repeater is off the air.
    @State private var remoteDevicesOutOfReach = false
    @AppStorage("debug.radioTcp.enabled") private var tcpRadioEnabled = false
    @AppStorage("debug.radioTcp.endpoint") private var tcpRadioEndpoint = "127.0.0.1:9000"
    #endif

    private func seedConversation(_ count: Int) async {
        guard let seedMessages, let first = conversations.wrappedValue.first else { return }
        await $failure.attempt(
            String(localized: "Messages Not Generated", comment: "Alert title: the debug filler did not write its messages.")
        ) {
            try await seedMessages(first.conversationAddress, count)
        }
    }

    var body: some View {
        if splits {
            // Laid out as the iPad Settings app is: the overview leads, and
            // the page it selects fills the rest, with a stack of its own so
            // what that page pushes stays beside the list.
            NavigationSplitView {
                overview(List(selection: $selection) { overviewSections })
                    .listStyle(.insetGrouped)
            } detail: {
                NavigationStack {
                    page(for: shownPage)
                        .radioToolbar()
                }
                // A fresh stack per page, and per request for one, so
                // nothing pushed earlier is left on top, and pages that seed
                // their state from their arguments are built again.
                .id([AnyHashable(shownPage), AnyHashable(pageRequest)])
            }
            .navigationSplitViewStyle(.balanced)
            .onChange(of: selection, initial: true) { settleSelection() }
            .onChange(of: identity == nil) { settleSelection() }
            .onChange(of: isLoadingIdentity) { settleSelection() }
            .onAppear { overviewHasAppeared = false }
        } else {
            overview(List { overviewSections })
                .navigationDestination(item: $pushedPage) { page in
                    pushedPageView(page)
                }
                .onAppear(perform: stackedOverviewAppeared)
        }
    }

    /// In the stack, `selection` follows the pushed page, so that whatever
    /// is open stays open if the window widens. The overview arriving pushes
    /// what was selected when the window narrowed; the overview coming back
    /// into view means the page was popped.
    private func stackedOverviewAppeared() {
        if overviewHasAppeared {
            selection = nil
        } else {
            overviewHasAppeared = true
            if let selection, isAvailable(selection) {
                pushedPage = selection
            }
        }
    }

    /// A page pushed over the overview, recorded as the selection.
    private func pushedPageView(_ target: SettingsPage) -> some View {
        page(for: target)
            .onAppear { selection = target }
    }

    /// Where the width is regular, Settings is a split view rather than a
    /// stack of pushed pages.
    private var splits: Bool {
        sizeClass == .regular
    }

    /// The selected page, or the radio's until `settleSelection` has caught
    /// up with a selection that is missing or cannot be built.
    private var shownPage: SettingsPage {
        guard let selection, isAvailable(selection) else { return .radio }
        return selection
    }

    /// Never an empty pane beside the list, as in the Settings app, nor one
    /// the list has no row for: the radio is the page that always exists.
    /// Kept in the selection itself so the list highlights the page shown,
    /// and a page that went away does not come back with the identity.
    private func settleSelection() {
        // Until the identity has been read, a page that needs it is not yet
        // known to be missing: a link that launched the app can ask for one.
        guard !isLoadingIdentity else { return }
        if selection.map(isAvailable) != true {
            selection = .radio
        }
    }

    private func isAvailable(_ page: SettingsPage) -> Bool {
        switch page {
        case .identity, .groups:
            identity != nil
        default:
            true
        }
    }

    private func overview<Overview: View>(_ list: Overview) -> some View {
        list
            .navigationTitle("Settings")
            .failureAlert($failure)
            .sheet(isPresented: $showsDeviceSetup) {
                DeviceSetupFlowView(
                    hostIdentity: identity?.publicIdentity,
                    companionIdentifier: radioSnapshot.localIdentifier,
                    companionName: radioSnapshot.name,
                    services: deviceSetupServices,
                    saveDevicePeer: saveDevicePeer,
                    isPeerSaved: isPeerSaved,
                    peerActions: peerActions
                )
                .presentationSizing(.form)
            }
    }

    /// A row that opens a page: pushed where the width is compact, and
    /// selected for the detail column where it is regular.
    @ViewBuilder
    private func pageLink<Label: View>(_ target: SettingsPage, @ViewBuilder label: () -> Label) -> some View {
        if splits {
            NavigationLink(value: target, label: label)
        } else {
            NavigationLink(destination: { pushedPageView(target) }, label: label)
        }
    }

    @ViewBuilder
    private var overviewSections: some View {
        Section {
            profileRow
            if identityError != nil {
                Text("Identity is unavailable while protected data is locked or storage cannot be accessed.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }

        Section {
            pageLink(.radio) {
                RadioSettingsRow(snapshot: radioSnapshot)
            }
            .accessibilityIdentifier("settings.radio")
            Button {
                showsDeviceSetup = true
            } label: {
                Label {
                    Text("Set Up a Device", comment: "Settings row: configure a nearby UMSH device, such as a repeater or a tracker.")
                        .foregroundStyle(.primary)
                } icon: {
                    SettingsIcon(systemImage: "badge.plus.radiowaves.right", color: .green)
                }
            }
        }

        Section {
            // Group membership belongs to the identity: the keys are
            // held by it, and switching identities would change the set.
            if identity != nil {
                pageLink(.groups) {
                    LabeledContent {
                        Text(groups.filter(\.joinedPhone).count, format: .number)
                    } label: {
                        Label {
                            Text("Groups")
                        } icon: {
                            SettingsIcon(systemImage: "key.fill", color: .orange)
                        }
                    }
                }
            }
            pageLink(.routing) {
                Label {
                    Text("Routing", comment: "Settings row: opens the page that sets how far this phone's transmissions may flood.")
                } icon: {
                    SettingsIcon(systemImage: "point.topleft.down.to.point.bottomright.curvepath", color: .indigo)
                }
            }
            pageLink(.regionDatabase) {
                LabeledContent {
                    if let version = regionService?.datasetVersion {
                        Text(verbatim: version)
                    }
                } label: {
                    Label {
                        Text("Region Database", comment: "Settings row: the bundled routing-region database. Its release is shown beside it.")
                    } icon: {
                        SettingsIcon(systemImage: "globe", color: .teal)
                    }
                }
            }
        }

        Section {
            Toggle(isOn: $allowsMessageRequests) {
                Label {
                    Text("Allow Message Requests", comment: "Switch: whether messages from senders the user has not accepted are kept as requests or declined.")
                } icon: {
                    SettingsIcon(systemImage: "hand.raised.fill", color: .blue)
                }
            }
            .accessibilityIdentifier("settings.messageRequests")
        }

        Section {
            pageLink(.diagnostics) {
                Label {
                    Text("Diagnostics", comment: "Settings row: opens the page with this launch's log and the app's and radio's versions.")
                } icon: {
                    SettingsIcon(systemImage: "waveform.path.ecg", color: .gray)
                }
            }
            .accessibilityIdentifier("settings.diagnostics")
            pageLink(.about) {
                Label {
                    Text("About UMSH", comment: "Settings row: opens the page with the app's version and website.")
                } icon: {
                    SettingsIcon(systemImage: "info", color: .gray)
                }
            }
            .accessibilityIdentifier("settings.about")
        }

        #if DEBUG
        Section("Interface") {
            pageLink(.componentGallery) { Text("Component Gallery") }
        }

        Section {
            Button("Terminate this app", role: .destructive) {
                // SIGKILL rather than exit(0): the app stays eligible for
                // CoreBluetooth to relaunch it, which a force-quit from
                // the app switcher deliberately does not. That makes this
                // the only way to watch a background relaunch stand the
                // pipeline up without a scene.
                kill(getpid(), SIGKILL)
            }
        } header: {
            Text("Background relaunch")
        } footer: {
            Text("Kills the app the way the system does when it reclaims memory, leaving the saved radio's connection armed. Power the radio on, or have another node send a message, and iOS should relaunch this app with no screen at all—far enough to store the message and raise a notification. Debug builds only.")
        }

        Section {
            Toggle("Radio over TCP", isOn: $tcpRadioEnabled)
            TextField("127.0.0.1:9000", text: $tcpRadioEndpoint)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .keyboardType(.URL)
                .font(.body.monospaced())
            if TcpEndpoint(tcpRadioEndpoint) == nil {
                Text("Give the bridge as host:port.")
                    .font(.caption)
                    .foregroundStyle(.red)
            }
        } header: {
            Text("Bridged radio")
        } footer: {
            Text("Reaches a companion radio over a socket instead of Bluetooth, which is the only way a simulator build can talk to real hardware. Bridge the radio's port with socat, then point this at it. Debug builds only.")
        }

        Section {
            Toggle("Staging mode", isOn: $stagingEnabled)
            if stagingEnabled, let stagedPeerSendsMessage {
                Button("Staged Message in 5 Seconds") {
                    stagedPeerSendsMessage(false)
                }
                Button("Staged Group Message in 5 Seconds") {
                    stagedPeerSendsMessage(true)
                }
            }
            if stagingEnabled, let stagedPeerLosesGroupMessage {
                Button("Staged Lost Group Message") {
                    stagedPeerLosesGroupMessage()
                }
            }
            if stagingEnabled, let stagedPeerReacts {
                Button("Staged Reaction in 5 Seconds") {
                    stagedPeerReacts()
                }
            }
            if stagingEnabled, let stagedPeerReplies {
                Button("Staged Reply in 5 Seconds") {
                    stagedPeerReplies()
                }
            }
            if stagingEnabled, let stagedPeerMeets {
                Button("Staged Peer Opens Add Peer") {
                    stagedPeerMeets(false)
                }
                Button("Staged Peer Opens Add Peer and Asks") {
                    stagedPeerMeets(true)
                }
            }
            if stagingEnabled, let stagedPeersBothAsk {
                Button("Two Staged Peers Ask") {
                    stagedPeersBothAsk()
                }
            }
            // Read once, when the staged air is first built; the air is
            // kept while staging is off, so only a relaunch changes it.
            // Said in the footer rather than left for someone to discover.
            Toggle("Staged device only scans Wi-Fi", isOn: $stagedWifiScanOnly)
            if stagingEnabled, let stagedDropTransmissions {
                Toggle("Drop everything sent", isOn: $dropsTransmissions)
                    .onChange(of: dropsTransmissions) { _, dropping in
                        stagedDropTransmissions(dropping)
                    }
            }
            if stagingEnabled, let stagedRemoteDevicesReachable {
                // Distinct from dropping sends: the ask leaves, and
                // nothing comes back—the shape every mesh-side screen
                // has to survive.
                Toggle("Remote device out of reach", isOn: $remoteDevicesOutOfReach)
                    .onChange(of: remoteDevicesOutOfReach) { _, outOfReach in
                        stagedRemoteDevicesReachable(!outOfReach)
                    }
            }
            Button("Reset staged data", role: .destructive) {
                // The app leaves staging first and erases only once the
                // staging core has stopped, so nothing is writing to the
                // database as it empties—and the next time staging is
                // switched on, the staged mesh is seeded afresh against
                // that day's clock.
                guard let resetStagedData else { return }
                Task { await resetStagedData() }
            }
            if stagedResetFailed {
                Text("The staged database could not be erased.")
                    .font(.caption)
                    .foregroundStyle(.red)
            }
        } header: {
            Text("Staging")
        } footer: {
            Text("Replaces this phone's data with a fabricated trail-crew mesh—peers, conversations, reactions and map nodes—and reports a companion radio that is attached, charged and holding a fix. For marketing screenshots. Staged content lives in its own database and never touches your real one. The scan-only switch gives the staged device a Wi-Fi receiver and no station, which is the other shape the Wi-Fi screen has to render; it takes effect at the next launch. Debug builds only.")
        }

        Section {
            Button("Seed 2000 Messages") {
                isSeeding = true
                Task {
                    await seedConversation(2_000)
                    isSeeding = false
                }
            }
            .disabled(isSeeding || conversations.wrappedValue.isEmpty)
            if isSeeding {
                HStack(spacing: 8) {
                    ProgressView()
                    Text("Seeding…").foregroundStyle(.secondary)
                }
            }
        } header: {
            Text("Developer")
        } footer: {
            Text("Fills the first conversation with generated messages, for checking how the transcript behaves at size. Debug builds only.")
        }
        #endif
    }

    /// Who this phone is, first: the card opens Your Identity.
    @ViewBuilder
    private var profileRow: some View {
        if let identity {
            pageLink(.identity) {
                ProfileCard(identity: identity, name: advertisedName)
            }
            .accessibilityIdentifier("settings.identity")
        } else if isLoadingIdentity {
            HStack {
                ProgressView()
                Text("Checking protected identity")
            }
        } else {
            Button {
                Task { await createIdentity() }
            } label: {
                Label("Create identity", systemImage: "person.crop.circle.badge.plus")
            }
        }
    }

    /// Every page Settings opens, built in one place for both the pushed
    /// links and the detail column.
    @ViewBuilder
    private func page(for page: SettingsPage) -> some View {
        switch page {
        case .identity:
            if let identity {
                IdentityDetailView(
                    identity: identity,
                    radioSnapshot: $radioSnapshot,
                    advertisedName: advertisedName,
                    saveAdvertisedName: saveAdvertisedName,
                    advertiseIdentity: advertiseIdentity,
                    identityShareURI: identityShareURI,
                    phoneDiscoverable: phoneDiscoverable,
                    setPhoneDiscoverable: setPhoneDiscoverable,
                    eraseIdentity: eraseIdentity,
                    startOver: startOver
                )
            }
        case .radio:
            radioDetail
        case .groups:
            GroupsView(
                groups: groups,
                groupConversations: groupConversations,
                actions: groupActions,
                messageActions: messageActions
            )
        case .routing:
            RoutingView()
        case .regionDatabase:
            regionDatabase
        case .diagnostics:
            DiagnosticsView(radio: radioSnapshot)
        case .about:
            AboutView()
        #if DEBUG
        case .componentGallery:
            ComponentGalleryView()
        #endif
        }
    }

    private var regionDatabase: some View {
        List {
            RegionDatabaseSection(
                version: regionService?.datasetVersion,
                regionCount: regionService?.regionCount,
                problem: regionService?.unavailableMessage
            )
        }
        .navigationTitle(Text("Region Database", comment: "Title of the page about the bundled routing-region database."))
    }

    private var radioDetail: some View {
        RadioDetailView(
            snapshot: $radioSnapshot,
            connect: connectRadio,
            reconnect: reconnectRadio,
            refresh: refreshRadio,
            disconnect: disconnectRadio,
            forget: forgetRadio,
            factoryReset: factoryResetRadio,
            reboot: rebootRadio,
            discoverRadios: discoverRadios,
            selectRadio: selectRadio,
            stopDiscovery: stopDiscovery,
            peerActions: peerActions,
            conversations: conversations,
            messageActions: messageActions,
            strandedRadios: strandedRadios,
            isRevokingStrandedRadios: isRevokingStrandedRadios,
            retryRevocation: retryRevocation,
            // Beside the list there is nothing to go back to: forgotten or
            // erased, the radio's page stays and shows how to find another.
            staysAfterRemoval: splits
        )
    }
}

/// The phone's own avatar and name, heading Settings.
private struct ProfileCard: View {
    let identity: LocalIdentitySnapshot
    let name: String

    private var trimmedName: String {
        name.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    var body: some View {
        IdentityHeader(style: .profile) { diameter in
            PeerAvatar(hint: identity.publicIdentity.hint, shape: .circle, diameter: diameter)
        } content: {
            VStack(alignment: .leading, spacing: 2) {
                if trimmedName.isEmpty {
                    Text("Your identity", comment: "Settings profile card title when this phone has no name.")
                        .font(.title2.weight(.semibold))
                    Text(verbatim: identity.publicIdentity.hint.text)
                        .font(.subheadline.monospaced())
                        .foregroundStyle(.secondary)
                } else {
                    Text(verbatim: trimmedName)
                        .font(.title2.weight(.semibold))
                    Text("Your identity", comment: "Settings profile card subtitle under this phone's name.")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
            }
        }
        .padding(.vertical, 6)
    }
}

/// Which radio, and whether anything is wrong with it, without opening it.
private struct RadioSettingsRow: View {
    let snapshot: RadioSnapshot

    var body: some View {
        Label {
            VStack(alignment: .leading, spacing: 2) {
                if let name = snapshot.name {
                    Text(verbatim: name)
                } else {
                    Text("Companion Radio", comment: "Settings row title before a radio reports its name.")
                }
                HStack(spacing: 6) {
                    Circle()
                        .fill(snapshot.shownLinkState.statusTone.color)
                        .frame(width: 8, height: 8)
                        .accessibilityHidden(true)
                    Text(snapshot.statusLine)
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
            }
        } icon: {
            SettingsIcon(systemImage: "antenna.radiowaves.left.and.right", color: .blue)
        }
        .accessibilityElement(children: .combine)
    }
}

/// The white symbol on a colored rounded square that marks a Settings row.
private struct SettingsIcon: View {
    let systemImage: String
    let color: Color
    @ScaledMetric(relativeTo: .body) private var size: CGFloat = 29

    var body: some View {
        Image(systemName: systemImage)
            .font(.system(size: size * 0.55, weight: .semibold))
            .foregroundStyle(.white)
            .frame(width: size, height: size)
            .background(color, in: RoundedRectangle(cornerRadius: size * 0.24, style: .continuous))
            .accessibilityHidden(true)
    }
}
