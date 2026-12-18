import CoreLocation
import SwiftUI
import UIKit
import UMSHMobileCore

struct IdentityDetailView: View {
    let identity: LocalIdentitySnapshot
    /// Advertising goes out only through a radio carrying this phone.
    @Binding var radioSnapshot: RadioSnapshot
    var advertisedName: String = ""
    var saveAdvertisedName: (String) async -> AppOperationResult = { _ in
        .failure(.unavailable(String(localized: "Saving is unavailable.", comment: "Error when this phone's name cannot be saved because nothing is set up to store it.")))
    }
    var advertiseIdentity: () async throws -> Void = { throw MobileAppError.NotRunning }
    var identityShareURI: (() async -> String)? = nil
    var phoneDiscoverable: Bool = true
    var setPhoneDiscoverable: ((Bool) async -> Void)? = nil
    /// Destroy the private key and come back as a new node, leaving the
    /// messages and contacts on the phone.
    var eraseIdentity: () async -> Void = {}
    /// The same, and the records too.
    var startOver: () async -> Void = {}

    @State private var shareURI = ""
    @State private var isAdvertising = false
    /// Set for a few seconds after an advertisement went out, while the
    /// Advertise tile reads "Sent".
    @State private var showsSent = false
    @State private var failure: FailureNotice?
    @State private var discoverableDraft = true
    @State private var showsCode = false
    @State private var editsName = false
    /// Whether the header has scrolled under the navigation bar, which then
    /// takes over the name.
    @State private var headerScrolledAway = false
    @State private var confirmsErase = false
    @State private var confirmsStartOver = false
    /// The second gate on Start Over. Only this one destroys transcripts,
    /// and it is the only thing in the app that does so with no undo.
    @State private var confirmsStartOverAgain = false
    /// Read straight from storage here rather than passed in: these drive
    /// the schedules in `AppRootView`, which reads the same keys, so a
    /// closure round trip would only add a way for the two to disagree.
    @AppStorage("phone.advertIntervalSeconds") private var phoneAdvertInterval = 0
    @AppStorage("phone.beaconIntervalSeconds") private var phoneBeaconInterval = 0
    @AppStorage("phone.shareLocation") private var phoneSharesLocation = false
    /// Optional, so an unset key reads the core's starting value rather than
    /// a literal copy of it; the computed values below fill it in.
    @AppStorage("phone.locationPrecision") private var storedLocationPrecision: Int?
    @ScaledMetric(relativeTo: .largeTitle) private var avatarDiameter: CGFloat = 96
    private let limits = CoreLimits.current

    private var phoneLocationPrecision: Int {
        get { Int(CoreLimits.locationPrecision(stored: storedLocationPrecision)) }
        nonmutating set { storedLocationPrecision = newValue }
    }

    private var address: String { identity.publicIdentity.canonicalAddress }
    private var link: String { shareURI.isEmpty ? identity.publicIdentity.nodeURI : shareURI }

    var body: some View {
        List {
            Section {
                header
                    .cardListRow()
                actions
                    .cardListRow()
            }

            announcementsSection

            Section {
                LabeledContent {
                    Text("This iPhone", comment: "Where this phone's private key is kept: on this device only.")
                } label: {
                    Text("Private key", comment: "Row label: where this phone's private key is kept.")
                }
                Button(role: .destructive) {
                    confirmsErase = true
                } label: {
                    Text("Erase Identity…", comment: "Button: destroy this phone's private key, keeping messages.")
                }
                .accessibilityIdentifier("identity.erase")
            } header: {
                Text("Key", comment: "Section header: this phone's private key.")
            }

            Section {
                Button(role: .destructive) {
                    confirmsStartOver = true
                } label: {
                    Text("Start Over…", comment: "Button: erase everything on this phone and return to first launch.")
                }
                .accessibilityIdentifier("identity.startOver")
            }
        }
        .onScrollGeometryChange(for: Bool.self) { geometry in
            geometry.contentOffset.y + geometry.contentInsets.top > avatarDiameter + 40
        } action: { _, scrolledAway in
            withAnimation(.easeInOut(duration: 0.15)) { headerScrolledAway = scrolledAway }
        }
        .navigationTitle(Text("Your identity", comment: "Title of the page about this phone's identity."))
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .principal) {
                displayName
                    .font(.headline)
                    .lineLimit(1)
                    .opacity(headerScrolledAway ? 1 : 0)
                    .accessibilityHidden(!headerScrolledAway)
            }
        }
        .transientNoticePresenter()
        .failureAlert($failure)
        .task {
            discoverableDraft = phoneDiscoverable
            await refreshShareURI()
        }
        .sheet(isPresented: $showsCode) {
            IdentityCodeSheet(
                localIdentity: identity,
                name: advertisedName,
                title: LocalizedStringResource("Your Code", comment: "Title of the sheet that shows this phone's own QR code and link, opened from Your Identity."),
                link: link,
                resolveLink: identityShareURI
            )
            .presentationSizing(.form)
        }
        .sheet(isPresented: $editsName) {
            EditNameSheet(name: advertisedName, save: saveName)
                .presentationDetents([.medium, .large])
                .presentationSizing(.form)
        }
        .confirmationDialog(
            Text("Erase This Identity?", comment: "Title of the dialog confirming that this phone's private key is destroyed."),
            isPresented: $confirmsErase,
            titleVisibility: .visible
        ) {
            Button(role: .destructive) {
                Task { await eraseIdentity() }
            } label: {
                Text("Erase Identity", comment: "Dialog button: destroy this phone's private key.")
            }
            Button(role: .cancel) {} label: {
                Text("Cancel", comment: "Dismisses a dialog without doing anything.")
            }
        } message: {
            Text("Destroys the private key; this phone becomes a new node. Old messages stay but are unreachable.", comment: "Body of the dialog confirming that this phone's private key is destroyed.")
        }
        .confirmationDialog(
            Text("Start Over?", comment: "Title of the first dialog confirming that everything on this phone is erased."),
            isPresented: $confirmsStartOver,
            titleVisibility: .visible
        ) {
            Button(role: .destructive) {
                confirmsStartOverAgain = true
            } label: {
                Text("Erase Everything", comment: "Dialog button: erase this phone's identity and every record.")
            }
            Button(role: .cancel) {} label: {
                Text("Cancel", comment: "Dismisses a dialog without doing anything.")
            }
        } message: {
            Text("Your identity, messages, contacts, groups, and paired radio are all erased. UMSH comes back as a first launch.", comment: "Body of the first dialog confirming Start Over.")
        }
        .confirmationDialog(
            Text("This cannot be undone.", comment: "Title of the second dialog confirming Start Over."),
            isPresented: $confirmsStartOverAgain,
            titleVisibility: .visible
        ) {
            Button(role: .destructive) {
                Task { await startOver() }
            } label: {
                Text("Erase Everything", comment: "Dialog button: erase this phone's identity and every record.")
            }
            Button(role: .cancel) {} label: {
                Text("Cancel", comment: "Dismisses a dialog without doing anything.")
            }
        } message: {
            Text("Nothing is backed up. Every message on this phone is about to be gone for good.", comment: "Body of the second dialog confirming Start Over.")
        }
    }

    // MARK: Header and actions

    @ViewBuilder
    private var displayName: some View {
        if advertisedName.isEmpty {
            Text("Your identity", comment: "Shown in place of this phone's name when it has none.")
        } else {
            Text(verbatim: advertisedName)
        }
    }

    private var header: some View {
        VStack(spacing: 8) {
            PeerAvatar(hint: identity.publicIdentity.hint, shape: .circle, diameter: avatarDiameter)
                .accessibilityHidden(true)
            displayName
                .font(.title.bold())
                .multilineTextAlignment(.center)
                .accessibilityAddTraits(.isHeader)
            AddressButton(address: address)
        }
        .frame(maxWidth: .infinity)
        .padding(.horizontal, 16)
    }

    private var actions: some View {
        ActionTileRow {
            ActionTile(
                title: LocalizedStringResource("QR Code", comment: "Action tile: show this phone's identity as a QR code."),
                systemImage: "qrcode"
            ) {
                showsCode = true
            }
            .accessibilityIdentifier("identity.qrCode")
            ShareActionTile(
                title: LocalizedStringResource("Share", comment: "Action tile: share this phone's identity link through the system share sheet."),
                systemImage: "square.and.arrow.up",
                item: link
            )
            .accessibilityIdentifier("identity.share")
            if showsSent {
                ActionTile(
                    title: LocalizedStringResource("Sent", comment: "Action tile, briefly after this phone's identity was advertised."),
                    systemImage: "checkmark"
                ) {}
                .tint(.green)
                .allowsHitTesting(false)
                .accessibilityIdentifier("identity.advertise")
            } else {
                ActionTile(
                    title: LocalizedStringResource("Advertise", comment: "Action tile: broadcast this phone's identity to nearby nodes now."),
                    systemImage: "dot.radiowaves.left.and.right",
                    isBusy: isAdvertising
                ) {
                    Task { await advertise() }
                }
                .disabled(!radioSnapshot.carriesThisPhone)
                .accessibilityIdentifier("identity.advertise")
            }
            ActionTile(
                title: LocalizedStringResource("Edit Name", comment: "Action tile: change the name this phone advertises."),
                systemImage: "pencil"
            ) {
                editsName = true
            }
            .accessibilityIdentifier("identity.editName")
        }
    }

    // MARK: Announcements

    private var announcementsSection: some View {
        Section {
            if setPhoneDiscoverable != nil {
                Toggle(isOn: Binding(
                    get: { discoverableDraft },
                    set: { newValue in
                        discoverableDraft = newValue
                        Task { await setPhoneDiscoverable?(newValue) }
                    }
                )) {
                    Text("Discoverable", comment: "Switch: whether this phone answers identity requests.")
                    Text("Answers nodes that ask who this phone is", comment: "Subtitle of the Discoverable switch.")
                }
                .accessibilityIdentifier("identity.discoverable")
            }
            Picker(selection: $phoneBeaconInterval) {
                ForEach(beaconIntervalChoices, id: \.self) { seconds in
                    Text(formattedAnnouncementInterval(seconds)).tag(Int(seconds))
                }
            } label: {
                Text("Beacon", comment: "Menu row: how often this phone sends a beacon.")
            }
            Picker(selection: $phoneAdvertInterval) {
                ForEach(advertisementIntervalChoices, id: \.self) { seconds in
                    Text(formattedAnnouncementInterval(seconds)).tag(Int(seconds))
                }
            } label: {
                Text("Identity", comment: "Menu row: how often this phone advertises its identity.")
            }
            Toggle(isOn: $phoneSharesLocation) {
                Text("Share location", comment: "Switch: whether this phone's identity carries its approximate location.")
                if let locationSubtitle {
                    Text(locationSubtitle)
                }
            }
            .accessibilityIdentifier("identity.shareLocation")
            if phoneSharesLocation {
                Picker(selection: Binding(
                    get: { phoneLocationPrecision },
                    set: { phoneLocationPrecision = $0 }
                )) {
                    ForEach(Int(limits.minLocationPrecision)...Int(limits.maxLocationPrecision), id: \.self) { precision in
                        Text(precisionChoice(UInt8(precision))).tag(precision)
                    }
                } label: {
                    Text("Precision", comment: "Menu row: how precisely this phone's shared location is given.")
                }
            }
        } header: {
            Text("Announcements", comment: "Section header: what this phone tells nearby nodes about itself.")
        }
    }

    /// What the Share location switch says under itself while it is on.
    private var locationSubtitle: String? {
        guard phoneSharesLocation else { return nil }
        if locationAccessDenied {
            return String(localized: "Location is off for UMSH", comment: "Subtitle of the Share location switch when iOS location access for UMSH is off.")
        }
        guard let meters = LocationPresentation.cellMeters(precisionBytes: UInt8(clamping: phoneLocationPrecision)) else {
            return nil
        }
        let size = LocationPresentation.cellSizeText(meters: meters)
        return String(
            localized: "An area about \(size) across",
            comment: "Subtitle of the Share location switch: how large an area announcements disclose. The placeholder is a length, such as 38 m."
        )
    }

    /// Live enough for a subtitle: re-read on every body evaluation, so it
    /// catches up when the user returns from iOS Settings.
    private var locationAccessDenied: Bool {
        let status = CLLocationManager().authorizationStatus
        return status == .denied || status == .restricted
    }

    private func precisionChoice(_ precision: UInt8) -> String {
        guard let meters = LocationPresentation.cellMeters(precisionBytes: precision) else {
            return LocationPresentation.precisionLabel(precisionBytes: precision)
        }
        let size = LocationPresentation.cellSizeText(meters: meters)
        return String(
            localized: "About \(size)",
            comment: "A location precision choice, by the width of the area it discloses. The placeholder is a length, such as 38 m."
        )
    }

    // MARK: Commands

    private func saveName(_ name: String) async -> AppOperationResult {
        let result = await saveAdvertisedName(name)
        if case .success = result {
            await refreshShareURI()
        }
        return result
    }

    private func advertise() async {
        guard !isAdvertising else { return }
        isAdvertising = true
        let sent = await $failure.attempt(
            String(localized: "Identity Not Advertised", comment: "Alert title: this phone's identity advertisement did not go out. The message says why.")
        ) {
            try await advertiseIdentity()
        }
        isAdvertising = false
        guard sent else { return }
        AccessibilityNotification.Announcement(
            String(localized: "Identity advertised", comment: "VoiceOver announcement once this phone's identity advertisement went out.")
        ).post()
        showsSent = true
        await refreshShareURI()
        try? await Task.sleep(for: .seconds(3))
        showsSent = false
    }

    private func refreshShareURI() async {
        if let identityShareURI {
            shareURI = await identityShareURI()
        }
    }
}

/// The address under the name, copied on a tap. Its own view so it reads
/// the notice presenter the page installs.
private struct AddressButton: View {
    let address: String
    @Environment(\.showTransientNotice) private var showTransientNotice

    var body: some View {
        Button {
            UIPasteboard.general.string = address
            showTransientNotice(LocalizedStringResource("Address copied", comment: "Brief notice after the address was copied."))
        } label: {
            Text(verbatim: CanonicalAddressView.grouped(address))
                .font(.footnote.monospaced())
                .foregroundStyle(Color(uiColor: .secondaryLabel))
                .multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true)
        }
        .buttonStyle(.plain)
        .accessibilityLabel(Text("Address", comment: "Row label: a node's public address."))
        .accessibilityValue(Text(verbatim: address))
        .accessibilityHint(Text("Copies the address.", comment: "VoiceOver hint on the address row."))
        .accessibilityIdentifier("identity.address")
    }
}

/// The name this phone advertises, edited apart from the page so a change
/// is saved deliberately rather than on Return.
private struct EditNameSheet: View {
    let name: String
    let save: (String) async -> AppOperationResult

    @State private var draft = ""
    @State private var isSaving = false
    @State private var failure: FailureNotice?
    @FocusState private var focused: Bool
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField(text: $draft) {
                        Text("Name", comment: "Placeholder of the field that edits this phone's name.")
                    }
                    .textInputAutocapitalization(.words)
                    .submitLabel(.done)
                    .focused($focused)
                    .onSubmit { Task { await commit() } }
                    .accessibilityIdentifier("identity.name.field")
                } footer: {
                    Text("Sent with your identity.", comment: "Footer under the field that edits this phone's name.")
                }
            }
            .navigationTitle(Text("Name", comment: "Title of the sheet that edits this phone's name."))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button {
                        dismiss()
                    } label: {
                        Text("Cancel", comment: "Closes a sheet without saving.")
                    }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button {
                        Task { await commit() }
                    } label: {
                        Text("Save", comment: "Button: keep the edited name.")
                    }
                    .disabled(isSaving || draft == name)
                    .accessibilityIdentifier("identity.name.save")
                }
            }
        }
        .failureAlert($failure)
        .onAppear {
            draft = name
            focused = true
        }
    }

    private func commit() async {
        guard !isSaving, draft != name else { return }
        isSaving = true
        defer { isSaving = false }
        switch await save(draft) {
        case .success:
            dismiss()
        case .failure(.cancelled):
            break
        case let .failure(error):
            failure = FailureNotice(
                title: String(localized: "Name Not Saved", comment: "Alert title: this phone's new name was not saved. The message says why."),
                message: error.localizedDescription
            )
        }
    }
}
