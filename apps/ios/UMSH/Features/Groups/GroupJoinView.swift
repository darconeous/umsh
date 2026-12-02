import SwiftUI
import UMSHMobileCore

/// The single way into a group: a public name, or an invitation URI.
///
/// Follows the staged import the app uses everywhere—acquire, parse locally,
/// preview, confirm—so nothing is stored and nothing is transmitted until
/// the user commits.
struct GroupJoinView: View {
    let actions: GroupActions
    /// Groups this phone still holds keys for but has left—the standard
    /// ones. Offered here, where the user has come looking for a group to
    /// join, and nowhere else.
    var rejoinable: [GroupSummary] = []
    /// Prefilled by a `umsh:gs:` or `umsh:gk:` link, which then validates
    /// immediately rather than waiting for the button.
    var initialInput: String? = nil
    /// Called with the conversation's address after a join that opened it,
    /// for callers that join in order to talk in the group. Joining alone
    /// dismisses without it.
    var onJoined: ((String) async throws -> Void)? = nil
    /// The page is its sheet's root, so it carries Cancel; pushed, it has
    /// Back instead.
    var isRoot = true

    @Environment(\.dismiss) private var dismiss
    @State private var showsScanner = false
    /// A group code the scanner handed back, looked up once it has closed.
    @State private var scannedLink: String?
    @State private var input = ""
    @State private var resolved: GroupPreview?
    @State private var problem: String?
    @State private var isInspecting = false
    @State private var isJoining = false
    @State private var alias = GroupAliasDraft()
    @State private var revealsKey = false
    @State private var failure: FailureNotice?

    var body: some View {
        Form {
            Section {
                HStack(alignment: .top) {
                    TextField("Group name or invitation", text: $input, axis: .vertical)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .font(.system(.body, design: .monospaced))
                    Button {
                        showsScanner = true
                    } label: {
                        Image(systemName: "qrcode.viewfinder")
                    }
                    .buttonStyle(.borderless)
                    .accessibilityLabel(Text("Scan Code", comment: "Button: scan a group's QR code into the field."))
                    .accessibilityIdentifier("joinGroup.scan")
                }
                Button("Look Up Group") { Task { await inspect() } }
                    .disabled(trimmedInput.isEmpty || isInspecting)
            } header: {
                Text("Group", comment: "Section header: a UMSH group, a shared key its members hold.")
            } footer: {
                Text("A public group is joined by name—anyone who knows the name can join it. A private group needs its invitation.")
            }

            if resolved == nil, !rejoinable.isEmpty {
                Section {
                    ForEach(rejoinable) { group in
                        Button(group.title) {
                            Task { await rejoin(group) }
                        }
                        .disabled(actions.rejoin == nil || isJoining)
                    }
                } header: {
                    Text("Suggested Groups")
                }
            }

            if let resolved {
                previewSection(resolved)
                detailsSection(resolved)
                confirmSection(resolved)
            }

            if let problem {
                Section { Text(problem).foregroundStyle(.red) }
            }
        }
        .navigationTitle("Join Group")
        .toolbar {
            if isRoot {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
            }
        }
        .task {
            if let initialInput, input.isEmpty {
                input = initialInput
                await inspect()
            }
        }
        .fullScreenCover(isPresented: $showsScanner, onDismiss: lookUpScanned) {
            CodeScannerView(
                refusal: LocalizedStringResource("Not a group code", comment: "Scanner pill on Join Group: the code in view is not a group's."),
                accepts: \.isGroup
            ) { code in
                if case let .group(link) = code {
                    scannedLink = link
                }
                showsScanner = false
            }
        }
        .failureAlert($failure)
    }

    @ViewBuilder
    private func previewSection(_ resolved: GroupPreview) -> some View {
        Section(resolved.preview.kind == .public ? "Public Group" : "Private Group Invitation") {
            if let name = resolved.preview.displayName, !name.isEmpty {
                LabeledContent("Name", value: name)
            }
            LabeledContent("Identifier") {
                Text(hex(resolved.preview.groupHint))
                    .font(.body.monospaced())
            }

            if resolved.preview.kind == .privateKey {
                DisclosureGroup("Group key", isExpanded: $revealsKey) {
                    Text(hex(resolved.preview.key))
                        .font(.caption.monospaced())
                        .textSelection(.enabled)
                }
                Text("Anyone holding this key can read the group and send messages that appear to come from any member. Treat the invitation as a secret.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                Text("The name is not a password. Anyone who knows it can join and read everything sent here.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            if resolved.wellKnown?.group == .emergency {
                Text("Traffic here is unencrypted and signed, so anyone in range can read it and every message identifies its sender.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            Text("Looking up a group does not join it or transmit anything.")
                .font(.caption)
                .foregroundStyle(.secondary)
        }

        if let existing = resolved.existing {
            Section {
                Label("Already joined as “\(existing.title)”", systemImage: "checkmark.circle.fill")
                    .foregroundStyle(.secondary)
                Text("This is the same key you already hold. Continuing updates its local details instead of adding a second group.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }

        if let conflict = resolved.nameConflict {
            Section {
                Label("A different group is already called “\(conflict.title)”", systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(.orange)
                Text("Same name, different key—they are separate groups and messages will not cross between them. Give this one a different name to tell them apart.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
    }

    private func detailsSection(_ resolved: GroupPreview) -> some View {
        Section {
            LabeledContent("Alias") {
                TextField(
                    resolved.preview.displayName ?? "Optional",
                    text: Binding(get: { alias.text }, set: { alias.type($0) })
                )
                    .multilineTextAlignment(.trailing)
            }
        } header: {
            Text("Local Details")
        } footer: {
            Text("Stored only on this phone. An alias replaces the group's name here without changing it for anyone else.")
        }
    }

    private func confirmSection(_ resolved: GroupPreview) -> some View {
        Section {
            Button(resolved.existing == nil ? "Join Group" : "Update Local Details") {
                Task { await join(resolved) }
            }
            .buttonStyle(.borderedProminent)
            .disabled(isJoining || actions.join == nil)
        }
    }

    /// Fill the field with the scanned group code and look it up.
    private func lookUpScanned() {
        guard let link = scannedLink else { return }
        scannedLink = nil
        input = link
        Task { await inspect() }
    }

    private var trimmedInput: String {
        input.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private func inspect() async {
        isInspecting = true
        defer { isInspecting = false }
        guard let preview = actions.preview else { return }
        switch await preview(trimmedInput) {
        case let .success(value):
            resolved = value
            problem = nil
            alias.previewed(value.existing)
        case let .failure(error):
            resolved = nil
            problem = message(for: error)
        }
    }

    /// Join what was looked up, by the text it was looked up from. An empty
    /// alias leaves a new group unnamed and clears a held one's alias.
    private func join(_ resolved: GroupPreview) async {
        guard let join = actions.join else { return }
        isJoining = true
        defer { isJoining = false }
        let draft = alias
        var address: String?
        let didJoin = await $failure.attempt(Self.notJoinedTitle) {
            address = try await draft.join(
                resolved.input,
                existing: resolved.existing,
                openConversation: onJoined != nil,
                through: join
            )
        }
        guard didJoin else { return }
        if let onJoined, let address {
            await $failure.attempt(Self.conversationUnavailableTitle) { try await onJoined(address) }
        } else {
            dismiss()
        }
    }

    private func rejoin(_ group: GroupSummary) async {
        guard let rejoin = actions.rejoin else { return }
        isJoining = true
        defer { isJoining = false }
        if await $failure.attempt(Self.notJoinedTitle, { try await rejoin(group) }) {
            dismiss()
        }
    }

    private static var notJoinedTitle: String {
        String(localized: "Group Not Joined", comment: "Alert title: joining a group failed.")
    }

    private static var conversationUnavailableTitle: String {
        String(localized: "Conversation Unavailable", comment: "Alert title.")
    }

    private func message(for error: MeshEngineError) -> String {
        switch error {
        case .groupNameNotASCII:
            String(
                localized: "Group names use plain ASCII letters, digits, and punctuation. A name with other characters has no group behind it; share a private invitation instead.",
                comment: "A typed group name has characters no group can be named with."
            )
        case .groupNameTooLong:
            String(
                localized: "That group name is too long. Use 64 characters or fewer.",
                comment: "A typed group name is too long."
            )
        default:
            String(
                localized: "Enter a public group name, or a umsh:gs: or umsh:gk: invitation. Nothing was joined.",
                comment: "Typed text is neither a group name nor a group invitation."
            )
        }
    }

    private func hex(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }
}

/// The alias field's draft beside a preview. A held group's own alias is
/// filled in when a lookup first shows that group; filled in rather than
/// typed, it goes when a different group is looked up, so it never lands
/// on another group. Emptying the field clears the alias of the held
/// group the lookup showed.
struct GroupAliasDraft: Equatable {
    private(set) var text = ""
    /// Whether the user typed the text, rather than it being filled in.
    private var typed = false
    /// The held group the last lookup showed, nil for one not held.
    private var shownFor: UUID?

    /// The user typed in the field.
    mutating func type(_ alias: String) {
        text = alias
        typed = true
    }

    /// A lookup succeeded, showing `existing` when the phone holds it.
    mutating func previewed(_ existing: GroupSummary?) {
        guard existing?.id != shownFor else { return }
        if !typed { text = "" }
        shownFor = existing?.id
        if text.isEmpty, let own = existing?.alias {
            text = own
            typed = false
        }
    }

    /// What Join sends for `existing`, the group the last lookup showed:
    /// the trimmed alias, or nil; and whether to clear the alias it holds.
    func outcome(for existing: GroupSummary?) -> (alias: String?, clears: Bool) {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        let named = trimmed.isEmpty ? nil : trimmed
        return (named, named == nil && existing?.alias != nil)
    }

    /// Join `input` through `join` with what the field holds for
    /// `existing`, the held group the last lookup showed.
    @MainActor
    func join(
        _ input: String,
        existing: GroupSummary?,
        openConversation: Bool,
        through join: (_ input: String, _ alias: String?, _ clearAlias: Bool, _ openConversation: Bool) async throws -> String?
    ) async throws -> String? {
        let outcome = outcome(for: existing)
        return try await join(input, outcome.alias, outcome.clears, openConversation)
    }
}

#Preview {
    NavigationStack {
        GroupJoinView(actions: .unavailable)
    }
}
