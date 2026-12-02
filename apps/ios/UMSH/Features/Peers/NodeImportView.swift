import SwiftUI
import UMSHMobileCore

/// Enter Address: a node's link, Base58 address, or hex key, previewed as
/// soon as it parses, then saved or messaged.
///
/// The preview is the node's own claims about itself. It carries no badge
/// either way: a signature says only that the key made the claims, not
/// that they are true. Only a signature that fails is worth a warning.
struct NodeImportView: View {
    let inspectPeerIdentity: (String) async -> Result<MeshNodeURIPreview, MeshEngineError>
    /// Save the previewed node, starting a conversation when asked. A
    /// failure stays on this page and says why.
    let save: (MeshNodeURIPreview, PeerImportDetails, Bool) async throws -> Void
    /// Prefilled by a scanned code, or by a URL-scheme open that did not
    /// parse, so the page previews it or says why at once.
    var initialInput: String? = nil
    /// The page is the sheet's root, so it carries Cancel; pushed, it has
    /// Back instead.
    var isRoot = true

    @Environment(\.dismiss) private var dismiss
    @ScaledMetric(relativeTo: .title2) private var avatarDiameter: CGFloat = 56
    @State private var input = ""
    @State private var preview: MeshNodeURIPreview?
    /// The text does not parse as a node.
    @State private var unreadable = false
    @State private var saveProblem: String?
    @State private var isSaving = false
    @State private var name = ""
    @FocusState private var addressFocused: Bool

    /// How long typing has to pause before the text is read.
    private static let settle: Duration = .milliseconds(250)

    var body: some View {
        Form {
            Section {
                HStack(alignment: .top) {
                    TextField(
                        String(localized: "Link, address, or key", comment: "Placeholder of the field a node's link, address, or key is entered in."),
                        text: $input,
                        axis: .vertical
                    )
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .font(.system(.body, design: .monospaced))
                    .focused($addressFocused)
                    .accessibilityIdentifier("enterAddress.field")
                    if !input.isEmpty {
                        Button {
                            input = ""
                        } label: {
                            Image(systemName: "xmark.circle.fill")
                                .foregroundStyle(.secondary)
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel(Text("Clear", comment: "Button: empty the text field."))
                    }
                }
            } footer: {
                if unreadable {
                    Text("Not a node's link, address, or key.", comment: "Enter Address: the text does not name a node.")
                        .foregroundStyle(.red)
                } else {
                    Text("A link, address, or key.", comment: "Enter Address: what the field takes.")
                }
            }

            if let preview {
                previewSection(preview)
                Section {
                    TextField(String(localized: "Name (optional)", comment: "Placeholder: this phone's own name for a peer."), text: $name)
                } footer: {
                    Text("Kept on this phone.", comment: "Footer under a peer's local name.")
                }
            }

            if let saveProblem {
                Section { Text(saveProblem).foregroundStyle(.red) }
            }
        }
        .safeAreaInset(edge: .bottom) { actions }
        .navigationTitle(Text("Enter Address", comment: "Title of the page a node's link, address, or key is typed on."))
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            if isRoot {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
            }
        }
        .onAppear {
            if let initialInput, input.isEmpty {
                input = initialInput
            }
        }
        .task {
            // Opened to type into: start with the keyboard up. Focus set
            // while the page is still being pushed is dropped, so wait for
            // the transition to finish.
            guard input.isEmpty else { return }
            try? await Task.sleep(for: .milliseconds(450))
            addressFocused = true
        }
        .task(id: trimmedInput) { await inspect() }
        .transientNoticePresenter()
    }

    @ViewBuilder
    private func previewSection(_ preview: MeshNodeURIPreview) -> some View {
        Section {
            HStack(spacing: 14) {
                PeerAvatar(
                    hint: preview.publicIdentity.hint,
                    shape: preview.identity.map(PeerAvatarShape.init(identity:)) ?? .hexagon,
                    diameter: avatarDiameter
                )
                VStack(alignment: .leading, spacing: 2) {
                    if let advertised = preview.identity?.name, !advertised.isEmpty {
                        Text(advertised)
                            .font(.title3.weight(.bold))
                    } else {
                        Text(verbatim: preview.publicIdentity.hint.text)
                            .font(.title3.weight(.bold).monospaced())
                    }
                    Text(previewCaption(preview))
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
            }
            .accessibilityElement(children: .combine)
            if let identity = preview.identity {
                AdvertisedIdentityRows(identity: identity)
                // Import is the moment a bad signature is worth acting on;
                // a good one says nothing.
                AdvertisedIdentityWarning(identity: identity)
            }
        } header: {
            Text("Preview", comment: "Section header: what a node's link or address shows before it is saved.")
        }
    }

    /// Save Peer and Message, pinned under the form.
    private var actions: some View {
        HStack(spacing: 12) {
            Button {
                Task { await importPeer(startConversation: false) }
            } label: {
                Text("Save Peer", comment: "Button: save the previewed node as a peer.")
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(.bordered)
            .accessibilityIdentifier("enterAddress.save")
            Button {
                Task { await importPeer(startConversation: true) }
            } label: {
                Text("Message", comment: "Button: save the previewed node and open a conversation with it.")
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .accessibilityIdentifier("enterAddress.message")
        }
        .controlSize(.large)
        .buttonBorderShape(.capsule)
        .disabled(preview == nil || isSaving)
        .padding(.horizontal, 16)
        .padding(.vertical, 8)
        .background(.bar)
    }

    private var trimmedInput: String {
        input.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    /// Read the text once typing pauses. Empty text clears the preview
    /// without calling it wrong.
    private func inspect() async {
        let text = trimmedInput
        guard !text.isEmpty else {
            preview = nil
            unreadable = false
            return
        }
        // The first read of prefilled text runs at once.
        if text != initialInput?.trimmingCharacters(in: .whitespacesAndNewlines) {
            do { try await Task.sleep(for: Self.settle) } catch { return }
        }
        let result = await inspectPeerIdentity(text)
        guard !Task.isCancelled else { return }
        switch result {
        case let .success(value):
            if value.publicIdentity.canonicalAddress != preview?.publicIdentity.canonicalAddress {
                saveProblem = nil
            }
            preview = value
            unreadable = false
        case .failure:
            preview = nil
            unreadable = true
        }
    }

    private func importPeer(startConversation: Bool) async {
        guard let preview else { return }
        isSaving = true
        defer { isSaving = false }
        do {
            try await save(preview, details, startConversation)
        } catch {
            saveProblem = MobileAppError.message(for: error)
        }
    }

    private var details: PeerImportDetails {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        return PeerImportDetails(alias: trimmed.isEmpty ? nil : trimmed)
    }

    private func previewCaption(_ preview: MeshNodeURIPreview) -> String {
        if preview.identity != nil {
            return String(localized: "Advertised details", comment: "Enter Address: the preview shows what the node says about itself.")
        }
        return preview.hasIdentityData
            ? String(localized: "Details unreadable", comment: "Enter Address: the link carries details that cannot be read.")
            : String(localized: "Public key only", comment: "Enter Address: the link or address names a key and nothing more.")
    }
}

/// An import accepted in the sheet but not yet performed.
///
/// The presenting view stores one of these, dismisses the sheet, and runs
/// the save from the sheet's `onDismiss`. Saving immediately would land the
/// new row while the sheet still covers the list, spending its insertion
/// animation out of sight; by `onDismiss` the list is back on screen to
/// show the arrival.
struct PendingPeerImport {
    let preview: MeshNodeURIPreview
    let details: PeerImportDetails
    let startConversation: Bool
}
