import SwiftUI
import UMSHMobileCore

/// What the Companion Radio page leads with, from the link's state and
/// whether a radio is saved at all.
enum RadioPageMode: Equatable {
    /// No saved radio and nothing under way.
    case empty
    /// On its way up, at this step.
    case connecting(RadioConnectionStep)
    /// Up: carrying traffic, or saving new settings.
    case connected
    /// A saved radio out of reach, with a standing request to connect.
    case waiting
    /// The last attempt failed, including a radio that would not take this
    /// phone as its host.
    case failed
    /// A saved radio, not connected and not trying to.
    case disconnected
    case disconnecting

    init(linkState: RadioLinkState, hasSavedRadio: Bool, hasProblem: Bool) {
        // A radio that refused to be set up for this phone sits waiting for
        // a host with the reason on the snapshot; the core tries once per
        // connection, so it reads as a failure with Reconnect.
        if linkState == .awaitingHost, hasProblem {
            self = .failed
            return
        }
        switch linkState {
        case .attached, .ready, .configuring:
            self = .connected
        case .waitingForRadio:
            self = .waiting
        case .failed:
            self = .failed
        case .disconnecting:
            self = .disconnecting
        case .idle, .unavailable, .discovered:
            self = hasSavedRadio ? .disconnected : .empty
        case .scanning, .connecting, .reconnecting, .pairing, .attaching, .synchronizing,
             .awaitingHost, .provisioning:
            self = .connecting(linkState.connectionStep ?? .connect)
        }
    }
}

extension RadioStatusTone {
    var color: Color {
        switch self {
        case .connected: .green
        case .working: .orange
        case .problem: .red
        case .off: .gray
        }
    }
}

struct RadioDetailView: View {
    @Binding var snapshot: RadioSnapshot
    let connect: () async -> Void
    let reconnect: () async -> Void
    let refresh: () async -> Void
    let disconnect: () async -> Void
    var forget: () async -> Void = {}
    var factoryReset: () async throws -> Void = {}
    var reboot: () async throws -> Void = {}
    let discoverRadios: () async -> AsyncStream<[DiscoveredRadio]>
    let selectRadio: (UUID) async throws -> Void
    let stopDiscovery: () async -> Void
    /// So the radio's own node identity opens the same peer sheet as any
    /// other node.
    var peerActions: PeerActions = .unavailable
    /// Conversation list plus messaging closures for that peer sheet, so
    /// "Message" there opens a working transcript.
    var conversations: Binding<[DirectConversationSummary]> = .constant([])
    var messageActions: ChatMessageActions = .unavailable
    /// Radios other than this one still holding this phone's identity.
    var strandedRadios: [StoredClaimedRadio] = []
    var isRevokingStrandedRadios = false
    var retryRevocation: () async -> Void = {}
    /// Presented as a sheet rather than pushed, so it needs its own way out.
    var showsDoneButton = false
    /// Shown where there is nothing to go back to, as a split view's
    /// detail: forgetting or erasing the radio leaves the page up, empty,
    /// rather than closing it.
    var staysAfterRemoval = false
    @Environment(\.dismiss) private var dismiss
    @Environment(\.horizontalSizeClass) private var sizeClass
    /// Whether the wide layout has room to set sections side by side.
    @State private var fitsTwoColumns = false
    @State private var confirmsForget = false
    @State private var confirmsFactoryReset = false
    /// The last restart or factory reset that could not be sent. One slot
    /// for both: only one of them is ever in flight, and the title says
    /// which it was.
    @State private var failure: FailureNotice?
    /// Both commands fail the same way: the radio link did not carry them.
    /// Fixed rather than the core's reason, since these are link errors, not
    /// the core's.
    private static var radioActionUnsent: String {
        String(localized: "The request did not reach the radio.", comment: "Why a radio restart or factory reset was not sent.")
    }
    @State private var confirmsReboot = false
    @State private var showsRadioPicker = false
    @State private var radioAccessories = RadioAccessories.shared
    @ScaledMetric(relativeTo: .title) private var photoSize: CGFloat = 84
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    #if DEBUG && targetEnvironment(simulator)
    @AppStorage("debug.radioLan.enabled") private var lanRadioEnabled = false
    #endif

    private var mode: RadioPageMode {
        // A system-picker radio with no authorization left cannot connect
        // at all; finding one is the only way forward.
        if RadioAccessories.usesSystemPicker, radioAccessories.inventory.needsRadioSetup {
            return .empty
        }
        return RadioPageMode(
            linkState: snapshot.linkState,
            hasSavedRadio: snapshot.localIdentifier != nil,
            hasProblem: snapshot.problemDescription != nil
        )
    }

    /// A saved radio still waiting for the iOS setup dialog to finish.
    private var needsMigration: Bool {
        RadioAccessories.usesSystemPicker && radioAccessories.inventory.migrationID != nil
    }

    private var isAttached: Bool {
        snapshot.linkState == .attached || snapshot.linkState == .ready
    }

    /// The link is up, attached or still syncing: enough to carry a
    /// restart or a factory reset, which are how a radio that would not
    /// take this phone is recovered.
    private var isLinkUp: Bool {
        isAttached || snapshot.linkState.connectionStep == .sync
    }

    /// Why no radio can be found or connected, while the page is empty.
    private var emptyReason: String? {
        if let problem = snapshot.problemDescription {
            return problem
        }
        return snapshot.linkState == .unavailable ? snapshot.linkState.statusLabel : nil
    }

    private var board: RadioBoardCatalog.Board? {
        RadioBoardCatalog.bundled.board(modelID: radioAccessories.modelID(for: snapshot.localIdentifier))
    }

    /// Where the width is regular the page is laid out as cards, so that
    /// sections can sit side by side; elsewhere it is a list.
    private var usesWideLayout: Bool {
        sizeClass == .regular
    }

    var body: some View {
        layout
            .navigationTitle(Text("Companion Radio", comment: "Title of the page about the phone's companion radio."))
            .navigationBarTitleDisplayMode(.inline)
            .task {
                await refresh()
            }
            .refreshable {
                await refresh()
            }
            .toolbar {
                if showsDoneButton {
                    ToolbarItem(placement: .confirmationAction) {
                        Button("Done") { dismiss() }
                    }
                }
            }
            .confirmationDialog(
                "Forget This Companion Radio?",
                isPresented: $confirmsForget,
                titleVisibility: .visible
            ) {
                Button("Forget This Radio", role: .destructive) {
                    Task {
                        await forget()
                        if !staysAfterRemoval {
                            dismiss()
                        }
                    }
                }
                Button("Cancel", role: .cancel) {}
            } message: {
                if RadioAccessories.usesSystemPicker {
                    Text("The app stops reconnecting to this radio. To add it again, open its pairing window and choose Find a Radio.", comment: "Forget radio confirmation, when radios are added through the iOS accessory picker.")
                } else {
                    Text("The app stops reconnecting to this radio. To add it again, choose Find a Radio.", comment: "Forget radio confirmation.")
                }
            }
            .confirmationDialog(
                "Restart This Radio?",
                isPresented: $confirmsReboot,
                titleVisibility: .visible
            ) {
                Button("Restart", role: .destructive) {
                    Task {
                        do {
                            try await reboot()
                        } catch {
                            failure = FailureNotice(
                                title: String(localized: "Restart Not Sent", comment: "Alert title: the radio was not asked to restart."),
                                message: Self.radioActionUnsent
                            )
                        }
                    }
                }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("The radio power-cycles and keeps everything it has saved, including its pairing with this phone. It disconnects while it restarts and reconnects on its own.")
            }
            .confirmationDialog(
                "Factory Reset This Radio?",
                isPresented: $confirmsFactoryReset,
                titleVisibility: .visible
            ) {
                Button("Erase Everything and Reboot", role: .destructive) {
                    Task {
                        do {
                            try await factoryReset()
                            if !staysAfterRemoval {
                                dismiss()
                            }
                        } catch {
                            failure = FailureNotice(
                                title: String(localized: "Factory Reset Not Sent", comment: "Alert title: the radio was not asked to factory reset."),
                                message: Self.radioActionUnsent
                            )
                        }
                    }
                }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("Permanently erases the radio's saved settings, its device identity, and every Bluetooth pairing, then reboots it to a blank factory state. This cannot be undone—you will need to set the radio up again from scratch.")
            }
            .failureAlert($failure)
            .sheet(isPresented: $showsRadioPicker, onDismiss: { Task { await stopDiscovery() } }) {
                NavigationStack {
                    RadioPickerView(
                        discoverRadios: discoverRadios,
                        selectRadio: selectRadio,
                        stopDiscovery: stopDiscovery
                    )
                }
                .presentationSizing(.form)
            }
    }

    // MARK: Layout

    @ViewBuilder
    private var layout: some View {
        if usesWideLayout {
            wideLayout
        } else {
            listLayout
        }
    }

    private var listLayout: some View {
        List {
            #if DEBUG && targetEnvironment(simulator)
            Section {
                lanRadioToggle
            }
            #endif
            if mode == .empty {
                emptySection
                strandedSection
            } else {
                headerSection
                strandedSection
                // Kept while settings are being saved: dropping the row
                // would pop the management screen pushed from it.
                if mode == .connected, snapshot.provisioning != nil, let manageCompanion = peerActions.manageCompanion {
                    manageSection(manageCompanion)
                }
                if mode == .connected, let provisioning = snapshot.provisioning {
                    meshSection(provisioning)
                    if provisioning.hasHostFiltering {
                        offlineSection(provisioning)
                    }
                }
                if let deviceIdentity = snapshot.deviceIdentity {
                    identitySection(deviceIdentity)
                    Section {
                        radioIDRow(deviceIdentity)
                    } header: {
                        connectionHeader
                    }
                }
                maintenanceSection
            }
        }
    }

    /// The same sections as the list, as cards: the header across the top
    /// with its buttons trailing, then pairs side by side where they fit.
    private var wideLayout: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 28) {
                #if DEBUG && targetEnvironment(simulator)
                GroupedCard {
                    lanRadioToggle
                }
                #endif
                if mode == .empty {
                    VStack(spacing: 28) {
                        emptyContent
                        strandedCard
                    }
                    .containerRelativeFrame(.vertical) { height, _ in height * 0.8 }
                } else {
                    wideHeader
                    strandedCard
                    if mode == .connected, snapshot.provisioning != nil, let manageCompanion = peerActions.manageCompanion {
                        GroupedCard {
                            manageRow(manageCompanion)
                        }
                    }
                    columns {
                        if mode == .connected, let provisioning = snapshot.provisioning {
                            GroupedCard {
                                meshRows(provisioning)
                            } header: {
                                meshHeader
                            }
                        }
                    } trailing: {
                        if mode == .connected, let provisioning = snapshot.provisioning, provisioning.hasHostFiltering {
                            GroupedCard {
                                offlineRows(provisioning)
                            } header: {
                                offlineHeader
                            }
                        }
                    }
                    columns {
                        if let deviceIdentity = snapshot.deviceIdentity {
                            VStack(spacing: 28) {
                                GroupedCard {
                                    identityRow(deviceIdentity)
                                } header: {
                                    identityHeader
                                }
                                GroupedCard {
                                    radioIDRow(deviceIdentity)
                                } header: {
                                    connectionHeader
                                }
                            }
                        }
                    } trailing: {
                        GroupedCard {
                            maintenanceRows
                        } header: {
                            maintenanceHeader
                        }
                        .buttonStyle(CardRowButtonStyle())
                    }
                }
            }
            .labeledContentStyle(CardRowLabeledContentStyle())
            .padding(.horizontal, fitsTwoColumns ? 40 : 20)
            .padding(.vertical, 20)
        }
        .background(Color(uiColor: .systemGroupedBackground))
        .onGeometryChange(for: Bool.self) { geometry in
            geometry.size.width >= 640
        } action: { fits in
            fitsTwoColumns = fits
        }
    }

    /// Two cards beside each other where there is room, and one above the
    /// other where there is not. Either may be absent; the other then takes
    /// the whole width. Only the layout changes with the width, never the
    /// cards' place in the view tree: a link given a new identity by a
    /// rotation would pop the page pushed from it.
    private func columns<Leading: View, Trailing: View>(
        @ViewBuilder _ leading: () -> Leading,
        @ViewBuilder trailing: () -> Trailing
    ) -> some View {
        let layout = fitsTwoColumns && !dynamicTypeSize.isAccessibilitySize
            ? AnyLayout(HStackLayout(alignment: .top, spacing: 24))
            : AnyLayout(VStackLayout(alignment: .leading, spacing: 28))
        return layout {
            leading()
            trailing()
        }
    }

    #if DEBUG && targetEnvironment(simulator)
    private var lanRadioToggle: some View {
        Toggle("Local network", isOn: $lanRadioEnabled)
    }
    #endif

    // MARK: Empty

    private var emptySection: some View {
        Section {
            emptyContent
        }
        .cardListRow()
    }

    private var emptyContent: some View {
        ContentUnavailableView {
            Label {
                Text("No Companion Radio", comment: "Companion Radio page title when no radio is saved.")
            } icon: {
                Image(systemName: "antenna.radiowaves.left.and.right")
                    .foregroundStyle(.tint)
            }
        } description: {
            VStack(spacing: 6) {
                Text("A radio carries your messages.", comment: "Companion Radio page, under No Companion Radio.")
                if let emptyReason {
                    Text(emptyReason)
                        .fontWeight(.medium)
                }
            }
        } actions: {
            findRadioButton
                .buttonStyle(.borderedProminent)
                .buttonBorderShape(.capsule)
                .controlSize(.large)
        }
    }

    @ViewBuilder
    private var findRadioButton: some View {
        let title = LocalizedStringResource("Find a Radio", comment: "Button: look for a companion radio to connect to.")
        if RadioAccessories.usesSystemPicker, radioAccessories.inventory.needsRadioSetup {
            RadioAccessoryPickerButton(migrationOnly: false, onFinished: selectRadio, title: title)
                .accessibilityIdentifier("radio.findRadio")
        } else {
            Button {
                showsRadioPicker = true
            } label: {
                Text(title)
            }
            .accessibilityIdentifier("radio.findRadio")
        }
    }

    // MARK: Header

    private var headerSection: some View {
        Section {
            VStack(alignment: .leading, spacing: 16) {
                headerIdentity(prominent: false)
                headerButtons
            }
            .padding(.vertical, 6)
        } footer: {
            headerFooter
        }
    }

    /// The header on the page's own background, as the Settings app heads
    /// a wide page: the buttons trailing where they fit beside it.
    private var wideHeader: some View {
        VStack(alignment: .leading, spacing: 12) {
            if fitsTwoColumns, !dynamicTypeSize.isAccessibilitySize {
                HStack(alignment: .top, spacing: 24) {
                    headerIdentity(prominent: true)
                    HStack(spacing: 12) { headerButtonList }
                        .headerButtonStyle()
                        .fixedSize()
                }
            } else {
                VStack(alignment: .leading, spacing: 16) {
                    headerIdentity(prominent: true)
                    headerButtons
                }
            }
            headerFooter
                .font(.footnote)
                .foregroundStyle(.secondary)
        }
    }

    /// The board's photo, then its name, model and state. Prominent is the
    /// larger size a wide page heads with.
    private func headerIdentity(prominent: Bool) -> some View {
        let identity = AnyLayout(dynamicTypeSize.isAccessibilitySize
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: 12))
            : AnyLayout(HStackLayout(alignment: .top, spacing: prominent ? 20 : 16)))
        return identity {
            boardPhoto(size: prominent ? photoSize * 10 / 7 : photoSize)
            VStack(alignment: .leading, spacing: 4) {
                Group {
                    if let name = snapshot.name {
                        Text(verbatim: name)
                    } else {
                        Text("Companion Radio", comment: "Companion Radio page heading before the radio reports its name.")
                    }
                }
                .font(prominent ? .title.weight(.bold) : .title3.weight(.bold))
                if let model = board?.name ?? snapshot.provisioning?.deviceModel {
                    Text(verbatim: model)
                        .font(prominent ? .body : .subheadline)
                        .foregroundStyle(.secondary)
                }
                statusArea
                    .padding(.top, 4)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    @ViewBuilder
    private var headerFooter: some View {
        if needsMigration {
            Text("Allow this radio in the iOS setup dialog.", comment: "Companion Radio page footer while a saved radio still needs the iOS accessory setup.")
        } else if mode == .waiting {
            Text("Connects when the radio is on and nearby.", comment: "Companion Radio page footer while waiting for a saved radio.")
        }
    }

    private func boardPhoto(size photoSize: CGFloat) -> some View {
        ZStack {
            RoundedRectangle(cornerRadius: photoSize * 0.19, style: .continuous)
                .fill(Color(.tertiarySystemFill))
            if let photo = board?.photo, UIImage(named: photo) != nil {
                Image(photo)
                    .resizable()
                    .scaledToFit()
                    .padding(photoSize * 0.08)
            } else {
                Image(systemName: "antenna.radiowaves.left.and.right")
                    .font(.system(size: photoSize * 0.4, weight: .medium))
                    .foregroundStyle(.tint)
            }
        }
        .frame(width: photoSize, height: photoSize)
        .accessibilityHidden(true)
    }

    @ViewBuilder
    private var statusArea: some View {
        switch mode {
        case let .connecting(step):
            RadioConnectionSteps(current: step)
        case .failed:
            VStack(alignment: .leading, spacing: 4) {
                Label {
                    Text(RadioLinkState.failed.statusLabel)
                } icon: {
                    Image(systemName: "exclamationmark.circle.fill")
                        .foregroundStyle(.red)
                }
                .font(.subheadline.weight(.medium))
                if let problem = snapshot.problemDescription {
                    Text(problem)
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
            }
        case .disconnecting:
            HStack(spacing: 6) {
                ProgressView()
                    .controlSize(.small)
                Text(snapshot.linkState.statusLabel)
            }
            .font(.subheadline.weight(.medium))
        default:
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 6) {
                    Circle()
                        .fill(snapshot.linkState.statusTone.color)
                        .frame(width: 9, height: 9)
                        .accessibilityHidden(true)
                    Text(snapshot.linkState.statusLabel)
                }
                .font(.subheadline.weight(.medium))
                if mode == .disconnected, let problem = snapshot.problemDescription {
                    Text(problem)
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                } else {
                    // Each minute, so a past reading's age stays true.
                    TimelineView(.everyMinute) { context in
                        batteryLine(now: context.date)
                    }
                }
            }
        }
    }

    @ViewBuilder
    private func batteryLine(now: Date) -> some View {
        let age = snapshot.batteryCached
            ? snapshot.batteryReadAt.map { AgePresentation.text(since: $0, now: now) }
            : nil
        let reading: (symbol: String, text: String)? = if let percentage = snapshot.batteryPercentage {
            (RadioToolbarItem.batterySymbol(for: percentage), (Double(percentage) / 100).formatted(.percent))
        } else if let millivolts = snapshot.batteryVoltageMillivolts {
            ("battery.100percent", formattedVolts(millivolts))
        } else {
            nil
        }
        if let reading {
            Label {
                if let age {
                    Text("\(reading.text) · \(age)", comment: "A battery reading from an earlier connection to the radio, then its age, such as “78% · 12 min. ago”.")
                } else {
                    Text(verbatim: reading.text)
                }
            } icon: {
                Image(systemName: reading.symbol)
            }
            .font(.subheadline)
            .foregroundStyle(.secondary)
            .accessibilityElement(children: .ignore)
            .accessibilityLabel(snapshot.batteryAccessibilityText(now: now) ?? reading.text)
        }
    }

    @ViewBuilder
    private var headerButtons: some View {
        ViewThatFits(in: .horizontal) {
            HStack(spacing: 12) { headerButtonList }
            VStack(spacing: 10) { headerButtonList }
        }
        .headerButtonStyle()
    }

    @ViewBuilder
    private var headerButtonList: some View {
        if needsMigration {
            RadioAccessoryPickerButton(migrationOnly: true) { _ in await reconnect() }
                .buttonStyle(.borderedProminent)
                .frame(maxWidth: .infinity)
            forgetButton
        } else {
            switch mode {
            case .empty, .disconnecting:
                EmptyView()
            case .connected:
                wideButton(id: "radio.disconnect") {
                    await disconnect()
                } label: {
                    Text("Disconnect", comment: "Button: take down the link to the companion radio, keeping it saved.")
                }
                .disabled(snapshot.linkState == .configuring)
                forgetButton
            case .connecting:
                // A connection attempt has no deadline of its own—Bluetooth
                // waits indefinitely for a radio that never answers—so the
                // way out stays available at every step.
                wideButton(role: .destructive, id: "radio.cancel") {
                    await disconnect()
                } label: {
                    if snapshot.linkState == .scanning {
                        Text("Stop Looking", comment: "Button: stop searching for companion radios.")
                    } else {
                        Text("Cancel", comment: "Button: abandon the connection to the companion radio under way.")
                    }
                }
            case .waiting:
                wideButton(id: "radio.stopWaiting") {
                    await disconnect()
                } label: {
                    Text("Stop Waiting", comment: "Button: stop waiting for the saved radio to come into reach.")
                }
                forgetButton
            case .failed, .disconnected:
                if snapshot.localIdentifier != nil {
                    reconnectButton
                    forgetButton
                } else {
                    findRadioButton
                        .buttonStyle(.borderedProminent)
                        .frame(maxWidth: .infinity)
                }
            }
        }
    }

    private var reconnectButton: some View {
        Button {
            Task {
                // A link that is up but stuck short of ready has to come
                // down first: the radio is set up for this phone once per
                // connection.
                if snapshot.linkState.connectionStep != nil {
                    await disconnect()
                }
                await reconnect()
            }
        } label: {
            Text("Reconnect", comment: "Button: try connecting to the saved companion radio again.")
                .frame(maxWidth: .infinity)
        }
        .buttonStyle(.borderedProminent)
        .accessibilityIdentifier("radio.reconnect")
    }

    private var forgetButton: some View {
        Button(role: .destructive) {
            confirmsForget = true
        } label: {
            Text("Forget", comment: "Button: remove the saved companion radio from this phone.")
                .frame(maxWidth: .infinity)
        }
        .accessibilityIdentifier("radio.forget")
    }

    private func wideButton<Label: View>(
        role: ButtonRole? = nil,
        id: String,
        action: @escaping () async -> Void,
        @ViewBuilder label: () -> Label
    ) -> some View {
        Button(role: role) {
            Task { await action() }
        } label: {
            label().frame(maxWidth: .infinity)
        }
        .accessibilityIdentifier(id)
    }

    // MARK: Sections

    @ViewBuilder
    private var strandedSection: some View {
        if !strandedRadios.isEmpty {
            Section {
                strandedRows
            }
        }
    }

    @ViewBuilder
    private var strandedCard: some View {
        if !strandedRadios.isEmpty {
            GroupedCard {
                strandedRows
            }
        }
    }

    private var strandedRows: some View {
        ForEach(strandedRadios, id: \.deviceAddress) { radio in
            strandedRadioRow(radio)
        }
    }

    private func strandedRadioRow(_ radio: StoredClaimedRadio) -> some View {
        HStack {
            Label {
                if let name = radio.name {
                    Text("\(name) still holds your identity",
                         comment: "Another radio this phone set up can still acknowledge for it. The placeholder is the radio's name.")
                } else {
                    Text("A radio still holds your identity",
                         comment: "Another radio this phone set up can still acknowledge for it.")
                }
            } icon: {
                Image(systemName: "exclamationmark.triangle.fill")
                    .foregroundStyle(.orange)
            }
            .font(.subheadline)
            Spacer()
            Button {
                Task { await retryRevocation() }
            } label: {
                Text("Retry", comment: "Button: ask the radio again to let go of this phone's identity.")
            }
            .buttonStyle(.bordered)
            .buttonBorderShape(.capsule)
            .disabled(isRevokingStrandedRadios || !isAttached)
        }
    }

    private func manageSection(_ manageCompanion: @escaping @MainActor (String) async throws -> ManageDeviceModel) -> some View {
        Section {
            manageRow(manageCompanion)
        }
    }

    private func manageRow(_ manageCompanion: @escaping @MainActor (String) async throws -> ManageDeviceModel) -> some View {
        // The same management sheet every device gets, over this
        // radio's own link: reads refresh on sight, and the radio's
        // unsolicited announcements keep the screens current.
        pageLink {
            let name = snapshot.name ?? String(
                localized: "Radio",
                comment: "What to call the attached radio before it reports a name."
            )
            ManageDeviceScreen(browsing: companionBrowsing) {
                try await manageCompanion(name)
            }
        } label: {
            Label {
                Text("Manage Device", comment: "Row: open the companion radio's own settings.")
                    .fontWeight(.semibold)
            } icon: {
                Image(systemName: "slider.horizontal.3")
            }
        }
        .accessibilityIdentifier("radio.manage")
    }

    private func meshSection(_ provisioning: RadioProvisioningSummary) -> some View {
        Section {
            meshRows(provisioning)
        } header: {
            meshHeader
        }
    }

    private var meshHeader: some View {
        Text("Mesh radio", comment: "Section header: the companion radio's mesh settings.")
    }

    @ViewBuilder
    private func meshRows(_ provisioning: RadioProvisioningSummary) -> some View {
        pageLink {
            List {
                RadioProvisioningSections(provisioning: provisioning)
            }
            .navigationTitle(Text("Mesh Radio", comment: "Title of the page listing every value of the radio's mesh settings."))
            .navigationBarTitleDisplayMode(.inline)
        } label: {
            VStack(alignment: .leading, spacing: 2) {
                Text(RadioPresetNames.title(for: provisioning))
                Text(verbatim: RadioPresetNames.phySummary(provisioning))
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
        }
        .accessibilityIdentifier("radio.mesh")
        if provisioning.dutyCycleLimit != nil || provisioning.dutyCycleNow != nil {
            LabeledContent {
                if let limit = provisioning.dutyCycleLimit {
                    if limit == UInt16.max {
                        Text("None", comment: "Transmit limit value: the radio has no duty-cycle limit.")
                    } else {
                        Text(verbatim: formattedDutyCycle(limit))
                    }
                }
            } label: {
                Text("Transmit limit", comment: "Row label: the most of each hour the radio may spend transmitting.")
                if let used = provisioning.dutyCycleNow {
                    Text("\(formattedDutyCycle(used)) used in the past hour", comment: "Under Transmit limit: how much of the past hour the radio spent transmitting. The placeholder is a percentage, such as 2.1%.")
                }
            }
        }
        if let saved = provisioning.saved {
            LabeledContent {
                if saved == .current {
                    Image(systemName: "checkmark")
                        .fontWeight(.semibold)
                        .foregroundStyle(.green)
                        .accessibilityLabel(saved.summary)
                } else {
                    Text(saved.summary)
                }
            } label: {
                Text("Saved for restart", comment: "Row label: whether the radio has its settings saved for its next start.")
                if let warning = saved.warning {
                    Text(warning)
                }
            }
        }
    }

    private func offlineSection(_ provisioning: RadioProvisioningSummary) -> some View {
        Section {
            offlineRows(provisioning)
        } header: {
            offlineHeader
        }
    }

    private var offlineHeader: some View {
        Text("Offline assistance", comment: "Section header: what the radio does for this phone while it is away.")
    }

    @ViewBuilder
    private func offlineRows(_ provisioning: RadioProvisioningSummary) -> some View {
        countRow(provisioning.filterCount) {
            Text("Receive filters", comment: "Row label: how many receive filters the radio holds for this phone.")
        }
        countRow(provisioning.hostGroupCount) {
            Text("Group keys", comment: "Row label: how many group keys the radio holds for this phone.")
        }
        countRow(provisioning.hostPeerCount) {
            Text("Peer keys", comment: "Row label: how many peer keys the radio holds for this phone.")
        }
        countRow(provisioning.queuedFrames) {
            Text("Queued frames", comment: "Row label: how many frames the radio holds for this phone.")
        }
        countRow(provisioning.droppedFrames.map(Int.init)) {
            Text("Dropped frames", comment: "Row label: how many frames the radio could not hold for this phone.")
        }
        if let autoAck = provisioning.autoAcknowledgmentEnabled {
            LabeledContent {
                if autoAck {
                    Image(systemName: "checkmark")
                        .fontWeight(.semibold)
                        .foregroundStyle(.green)
                        .accessibilityLabel(Text("On", comment: "Delegated acknowledgments are on."))
                } else {
                    Text("Off", comment: "Delegated acknowledgments are off.")
                }
            } label: {
                Text("Delegated acknowledgments", comment: "Row label: whether the radio acknowledges messages for this phone while it is away.")
            }
        }
    }

    @ViewBuilder
    private func countRow(_ count: Int?, @ViewBuilder label: () -> Text) -> some View {
        if let count {
            LabeledContent {
                Text(count.formatted())
            } label: {
                label()
            }
        }
    }

    private func identitySection(_ deviceIdentity: MeshPublicIdentity) -> some View {
        Section {
            identityRow(deviceIdentity)
        } header: {
            identityHeader
        }
    }

    private var identityHeader: some View {
        Text("Radio identity", comment: "Section header: the companion radio's own node on the mesh.")
    }

    private func identityRow(_ deviceIdentity: MeshPublicIdentity) -> some View {
        pageLink {
            PeerDetailView(
                peer: PeerSummary(
                    id: 0,
                    identity: deviceIdentity,
                    alias: nil,
                    advertisedName: snapshot.name,
                    systemRole: .companionRadio,
                    storedRole: .unknown
                ),
                radioSnapshot: $snapshot,
                conversations: conversations,
                actions: peerActions,
                messageActions: messageActions
            )
        } label: {
            HStack(spacing: 12) {
                PeerAvatar(hint: deviceIdentity.hint, shape: .hexagon, diameter: 40)
                VStack(alignment: .leading, spacing: 2) {
                    if let name = snapshot.name {
                        Text(verbatim: name)
                    }
                    Text(verbatim: deviceIdentity.hint.text)
                        .font(snapshot.name == nil ? .body.monospaced() : .subheadline.monospaced())
                        .foregroundStyle(snapshot.name == nil ? .primary : .secondary)
                }
            }
        }
        .accessibilityIdentifier("radio.identity")
    }

    private func radioIDRow(_ deviceIdentity: MeshPublicIdentity) -> some View {
        LabeledContent {
            Text(verbatim: deviceIdentity.canonicalAddress)
                .font(.body.monospaced())
                .lineLimit(1)
                .truncationMode(.middle)
                .textSelection(.enabled)
        } label: {
            Text("Radio ID", comment: "Row label: the radio's own node address.")
        }
    }

    private var connectionHeader: some View {
        Text("Connection", comment: "Section header on the Companion Radio page.")
    }

    private var maintenanceSection: some View {
        Section {
            maintenanceRows
        } header: {
            maintenanceHeader
        }
    }

    private var maintenanceHeader: some View {
        Text("Maintenance", comment: "Section header on the Companion Radio page: choosing, restarting, and resetting the radio.")
    }

    @ViewBuilder
    private var maintenanceRows: some View {
        Button {
            showsRadioPicker = true
        } label: {
            Label {
                Text("Choose Another Radio", comment: "Button: pick a different companion radio.")
            } icon: {
                Image(systemName: "arrow.left.arrow.right")
            }
        }
        .accessibilityIdentifier("radio.chooseAnother")
        if isLinkUp, snapshot.provisioning?.supportsReboot == true {
            // A restart keeps everything, so it sits above the control
            // that does not: it is the one to reach for first when a
            // radio is behaving oddly.
            Button {
                confirmsReboot = true
            } label: {
                Label {
                    Text("Restart Radio…", comment: "Button: restart the companion radio, after a confirmation.")
                } icon: {
                    Image(systemName: "arrow.clockwise")
                }
            }
            .accessibilityIdentifier("radio.restart")
            Button(role: .destructive) {
                confirmsFactoryReset = true
            } label: {
                Label {
                    Text("Factory Reset Radio…", comment: "Button: erase the companion radio, after a confirmation.")
                } icon: {
                    Image(systemName: "trash")
                }
            }
            .foregroundStyle(.red)
            .accessibilityIdentifier("radio.factoryReset")
        }
    }

    /// A row that pushes a page: a list's own link, or in a card a label
    /// with the chevron the list would have drawn.
    @ViewBuilder
    private func pageLink<Destination: View, Label: View>(
        @ViewBuilder destination: () -> Destination,
        @ViewBuilder label: () -> Label
    ) -> some View {
        if usesWideLayout {
            // A pushed page can take its link's environment, so it is
            // handed back the styles the cards set for themselves.
            NavigationLink {
                destination()
                    .buttonStyle(.automatic)
                    .labeledContentStyle(.automatic)
            } label: {
                GroupedCardLinkLabel(label: label)
            }
            .buttonStyle(.plain)
        } else {
            NavigationLink(destination: destination, label: label)
        }
    }

    /// How the management sheet's peer lists open a node from here: the
    /// same peer page they open anywhere else.
    private var companionBrowsing: RemotePeerBrowsing {
        RemotePeerBrowsing(knownPeers: peerActions.knownPeers) { peer in
            AnyView(
                PeerDetailView(
                    peer: peer,
                    radioSnapshot: $snapshot,
                    conversations: conversations,
                    actions: peerActions,
                    messageActions: messageActions
                )
            )
        }
    }
}

/// Connect, Sync, Ready: how far along a link on its way up is.
struct RadioConnectionSteps: View {
    let current: RadioConnectionStep
    @ScaledMetric(relativeTo: .caption) private var dot: CGFloat = 20

    var body: some View {
        Grid(horizontalSpacing: 4, verticalSpacing: 4) {
            GridRow {
                ForEach(RadioConnectionStep.allCases, id: \.self) { step in
                    marker(step)
                    if step != .ready {
                        Capsule()
                            .fill(step < current ? AnyShapeStyle(.tint) : AnyShapeStyle(.quaternary))
                            .frame(minWidth: 8, maxWidth: .infinity)
                            .frame(height: 3)
                    }
                }
            }
            GridRow {
                ForEach(RadioConnectionStep.allCases, id: \.self) { step in
                    Text(title(step))
                        .font(.caption)
                        .fontWeight(step == current ? .semibold : .regular)
                        .foregroundStyle(step <= current ? .primary : .secondary)
                        .fixedSize()
                    if step != .ready {
                        Color.clear.gridCellUnsizedAxes([.horizontal, .vertical])
                    }
                }
            }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Text(
            "Step \(current.rawValue + 1) of \(RadioConnectionStep.allCases.count): \(title(current))",
            comment: "VoiceOver: how far along the radio connection is, such as “Step 2 of 3: Sync”."
        ))
    }

    @ViewBuilder
    private func marker(_ step: RadioConnectionStep) -> some View {
        if step < current || current == .ready {
            Image(systemName: "checkmark")
                .font(.system(size: dot * 0.5, weight: .bold))
                .foregroundStyle(.white)
                .frame(width: dot, height: dot)
                .background(.tint, in: Circle())
        } else {
            ZStack {
                Circle().stroke(.quaternary, lineWidth: 3)
                if step == current {
                    Circle()
                        .trim(from: 0, to: 0.25)
                        .stroke(.tint, style: StrokeStyle(lineWidth: 3, lineCap: .round))
                        .rotationEffect(.degrees(-90))
                }
            }
            .frame(width: dot - 3, height: dot - 3)
            .frame(width: dot, height: dot)
        }
    }

    private func title(_ step: RadioConnectionStep) -> String {
        switch step {
        case .connect:
            String(localized: "Connect", comment: "Radio connection step: bringing the Bluetooth link up.")
        case .sync:
            String(localized: "Sync", comment: "Radio connection step: reading the radio's state and setting it up for this phone.")
        case .ready:
            String(localized: "Ready", comment: "Radio connection step: carrying mesh traffic.")
        }
    }
}

private extension View {
    /// The Companion Radio header's buttons, in the list and beside the
    /// wide header alike.
    func headerButtonStyle() -> some View {
        buttonStyle(.bordered)
            .buttonBorderShape(.capsule)
            .controlSize(.large)
    }
}

/// A `LabeledContent` row in a card, laid out as a list row is: the title,
/// any lines under it smaller and secondary, and the value trailing, or
/// under them at the accessibility sizes, where the two would not fit side
/// by side.
private struct CardRowLabeledContentStyle: LabeledContentStyle {
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize

    func makeBody(configuration: Configuration) -> some View {
        if dynamicTypeSize.isAccessibilitySize {
            VStack(alignment: .leading, spacing: 4) {
                label(configuration)
                configuration.content
                    .foregroundStyle(.secondary)
            }
        } else {
            HStack(alignment: .firstTextBaseline, spacing: 16) {
                label(configuration)
                Spacer(minLength: 0)
                configuration.content
                    .foregroundStyle(.secondary)
            }
        }
    }

    private func label(_ configuration: Configuration) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Group(subviews: configuration.label) { lines in
                if let title = lines.first {
                    title
                }
                ForEach(lines.dropFirst()) { line in
                    line
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
            }
        }
    }
}

/// A button row in a card, tappable across the whole row as a list row is,
/// not only on its text and icon.
private struct CardRowButtonStyle: PrimitiveButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        Button(role: configuration.role, action: configuration.trigger) {
            // The card's own minimum row height, so the target fills it.
            configuration.label
                .frame(maxWidth: .infinity, minHeight: 44, alignment: .leading)
                .contentShape(.rect)
        }
        .buttonStyle(.borderless)
    }
}
