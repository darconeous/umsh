import SwiftUI
import UIKit

/// A group's page: its name, what can be done with it, the facts people
/// check, and the rest of what this phone keeps about it.
///
/// The same page whether it is opened from Groups or from the header of the
/// group's chat. Routing and the invitation have screens of their own,
/// opened from here.
struct GroupDetailView: View {
    /// The group as it stood when this view was pushed. Anchors identity, and
    /// stands in if the group is left while the view is open.
    private let pushedGroup: GroupSummary
    /// The lists as they stand now, so an alias, a routing change, or a new
    /// message shows here without the page being pushed again.
    let groups: [GroupSummary]
    let groupConversations: [GroupConversationSummary]
    let actions: GroupActions
    let messageActions: ChatMessageActions
    /// Set when the page is opened from the chat it would otherwise open:
    /// Chat goes back there instead of opening a second copy.
    let returnToConversation: (() -> Void)?

    @Environment(\.dismiss) private var dismiss
    /// What is in the name field. Empty means no name of this phone's
    /// choosing, so the group goes by its own.
    @State private var nameDraft: String
    /// The alias as last saved here, ahead of the lists catching up.
    @State private var currentAlias: String?
    /// The latest alias save. Return, the focus leaving, and the page
    /// closing can each start one; chained, they reach the core in order and
    /// the later ones find nothing left to send.
    @State private var lastNameSave: Task<Void, Never>?
    @FocusState private var isNamingFocused: Bool
    @State private var regionText: String?
    @State private var shortGroupID: Data?
    @State private var messageCount: Int?
    /// What the notification switch shows until the lists come back with
    /// the new value, so it does not spring back mid-write.
    @State private var pendingNotifications: Bool?
    /// Notification writes still under way. The switch holds its pending
    /// value until the last of them is done, not the first.
    @State private var notificationWrites = 0
    @State private var isOpeningConversation = false
    @State private var isMakingInvitation = false
    /// Carries the URI itself rather than a presentation flag: a sheet driven
    /// by a separate boolean can be built before the value it needs lands.
    @State private var invitation: GroupInvitation?
    @State private var showsRouting = false
    @State private var showsClearDialog = false
    @State private var showsLeaveDialog = false
    @State private var failure: FailureNotice?
    /// Whether test messages on `EMERGENCY` notify. The runtime reads the
    /// same key.
    @AppStorage("notifications.testMessages") private var testMessageAlerts = false

    init(
        group: GroupSummary,
        groups: [GroupSummary] = [],
        groupConversations: [GroupConversationSummary] = [],
        actions: GroupActions,
        messageActions: ChatMessageActions = .unavailable,
        returnToConversation: (() -> Void)? = nil
    ) {
        pushedGroup = group
        self.groups = groups
        self.groupConversations = groupConversations
        self.actions = actions
        self.messageActions = messageActions
        self.returnToConversation = returnToConversation
        _nameDraft = State(initialValue: group.alias ?? "")
        _currentAlias = State(initialValue: group.alias)
    }

    /// This group as it stands now.
    private var group: GroupSummary {
        groups.first { $0.id == pushedGroup.id }
            ?? conversation?.group
            ?? pushedGroup
    }

    private var conversation: GroupConversationSummary? {
        groupConversations.first { $0.group.id == pushedGroup.id }
    }

    var body: some View {
        List {
            Section {
                hero
                    .frame(maxWidth: .infinity)
                    .cardListRow()
                if !verbs.isEmpty {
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
                    }
                    .cardListRow()
                }
                GroupGlanceStrip(
                    lastMessage: lastMessageDate,
                    regionText: group.regionCode == nil ? nil : regionText,
                    hopsText: hopsText,
                    openRouting: opensRouting ? { showsRouting = true } : nil,
                    regionIsFixed: !group.takesRegion,
                    hopsAreFixed: group.protocolMaxFloodHops != nil
                )
                .cardListRow()
            }

            rulesSection
            notificationsSection
            aboutSection
            destructiveSection
        }
        // No navigation title: the name is the first thing on the page, and
        // printing it twice reads as two different facts.
        .navigationBarTitleDisplayMode(.inline)
        .contentMargins(.top, 0, for: .scrollContent)
        .scrollDismissesKeyboard(.interactively)
        // A name typed and then navigated away from is one the user
        // believes they gave this group.
        .onDisappear { commitName() }
        .task(id: group.regionCode) {
            guard let code = group.regionCode else {
                regionText = nil
                return
            }
            regionText = await actions.describeRegion?(code)
        }
        .task(id: group.id) {
            guard let read = actions.shortGroupID else { return }
            shortGroupID = try? await read(group)
        }
        .task(id: conversation?.messageRevision) {
            guard let conversation else {
                messageCount = nil
                return
            }
            messageCount = await messageActions.countMessages(conversation.conversationAddress)
        }
        .navigationDestination(isPresented: $showsRouting) {
            GroupRoutingScreen(
                group: group,
                regionText: regionText,
                actions: actions,
                reportFailure: { failure = $0 }
            )
        }
        .sheet(item: $invitation) { item in
            GroupInviteSheet(group: group, invitation: item.uri)
                .presentationSizing(.form)
        }
        .failureAlert($failure)
        .transientNoticePresenter()
    }

    // MARK: Hero

    private var hero: some View {
        IdentityHeader(style: .hero) { diameter in
            GroupAvatar(group: group, size: diameter)
        } content: {
            VStack(spacing: 4) {
                if actions.setAlias != nil {
                    // Emptied, it goes back to the group's own name, which is
                    // what having no name of our own means.
                    TextField(text: $nameDraft) {
                        Text(verbatim: ownName)
                    }
                    .font(.title.bold())
                    .multilineTextAlignment(.center)
                    .textInputAutocapitalization(.words)
                    .autocorrectionDisabled()
                    .submitLabel(.done)
                    .focused($isNamingFocused)
                    .onSubmit { commitName() }
                    .onChange(of: isNamingFocused) { _, focused in
                        if !focused { commitName() }
                    }
                    // Sitting there, this is a label and reads like one; the
                    // gray placeholder shows only once editing starts.
                    .overlay {
                        if !isNamingFocused, nameDraft.isEmpty {
                            Text(verbatim: ownName)
                                .font(.title.bold())
                                .foregroundStyle(.primary)
                                .allowsHitTesting(false)
                        }
                    }
                    .accessibilityIdentifier("group.name")
                } else {
                    Text(verbatim: displayedName)
                        .font(.title.bold())
                        .multilineTextAlignment(.center)
                }
                subtitle
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            }
        }
        .padding(.top, 4)
    }

    /// What the group is, and its own name when this phone calls it
    /// something else: "Public group · “Eugene Hikers”".
    private var subtitle: Text {
        if let alias = currentAlias, let name = group.name, !name.isEmpty, name != alias {
            let kind = String(localized: group.kindTitle)
            return Text(
                "\(kind) · “\(name)”",
                comment: "Under a renamed group's name: what kind of group it is, then the group's own name."
            )
        }
        return Text(group.kindTitle)
    }

    /// What the group calls itself, for a phone that has not renamed it.
    private var ownName: String {
        if let name = group.name, !name.isEmpty { return name }
        return String(localized: "Group \(group.groupHintHex)", comment: "Name of a private group that was never named. The placeholder is its four-digit hex group hint.")
    }

    private var displayedName: String {
        currentAlias ?? ownName
    }

    // MARK: Verbs

    private var verbs: [GroupVerb] {
        var verbs: [GroupVerb] = []
        if group.joinedPhone, returnToConversation != nil || actions.enterConversation != nil {
            verbs.append(.chat)
        }
        // Every phone already holds the built-in groups.
        if group.kind != .builtin, actions.invitation != nil {
            verbs.append(.invite)
        }
        return verbs
    }

    private func isBusy(_ verb: GroupVerb) -> Bool {
        switch verb {
        case .chat: isOpeningConversation
        case .invite: isMakingInvitation
        }
    }

    private func perform(_ verb: GroupVerb) {
        switch verb {
        case .chat:
            if let returnToConversation {
                returnToConversation()
            } else {
                Task { await openConversation() }
            }
        case .invite:
            Task { await makeInvitation() }
        }
    }

    // MARK: Strip

    /// Whether Routing has anything to change: a region, or a hop limit the
    /// protocol leaves open.
    private var opensRouting: Bool {
        actions.setRouting != nil && (group.takesRegion || group.protocolMaxFloodHops == nil)
    }

    private var lastMessageDate: Date? {
        conversation?.lastMessage.map {
            Date(timeIntervalSince1970: TimeInterval($0.createdAtMilliseconds) / 1000)
        }
    }

    private var hopsText: String {
        if let fixed = group.protocolMaxFloodHops {
            return fixed.formatted()
        }
        if let hops = group.maxFloodHops {
            return hops.formatted()
        }
        return String(localized: "Default", comment: "Strip value: the group sets no hop limit of its own.")
    }

    // MARK: Sections

    @ViewBuilder
    private var rulesSection: some View {
        let rules = group.protocolRules
        if !rules.isEmpty {
            Section {
                ForEach(rules) { rule in
                    Label {
                        Text(rule.title)
                    } icon: {
                        Image(systemName: rule.systemImage)
                            .foregroundStyle(rule.tint.color)
                    }
                }
            } header: {
                Text("How This Group Works", comment: "Section header on a group page: the rules the protocol fixes for it.")
            }
        }
    }

    @ViewBuilder
    private var notificationsSection: some View {
        if actions.setNotifications != nil {
            Section {
                Toggle(isOn: Binding(
                    get: { pendingNotifications ?? group.notificationsEnabled },
                    set: { enabled in Task { await setNotifications(enabled) } }
                )) {
                    Text("Messages", comment: "Switch: notify for this group's messages.")
                }
                .accessibilityIdentifier("group.notify.messages")
                if group.isEmergency {
                    Toggle(isOn: $testMessageAlerts) {
                        Text("Test Messages", comment: "Switch on the EMERGENCY group's page: whether messages starting with TEST: notify.")
                    }
                    .accessibilityIdentifier("group.notify.tests")
                }
            } header: {
                Text("Notifications", comment: "Section header on a group page.")
            }
        }
    }

    @ViewBuilder
    private var aboutSection: some View {
        if shortGroupID != nil || group.joinedAt != nil {
            Section {
                if let shortGroupID {
                    CopyableIdentifierRow(
                        title: LocalizedStringResource("Group ID", comment: "Row label: a group's sixteen-byte short group ID."),
                        value: shortGroupID.map { String(format: "%02x", $0) }.joined(),
                        groupSize: 8,
                        copiedNotice: LocalizedStringResource("Group ID copied", comment: "Brief notice after a group's ID was copied."),
                        accessibilityHint: LocalizedStringResource("Copies the group ID.", comment: "VoiceOver hint on the group ID row.")
                    )
                    .accessibilityIdentifier("group.id")
                }
                if let joinedAt = group.joinedAt {
                    LabeledContent {
                        Text(joinedAt, format: .dateTime.year().month().day())
                    } label: {
                        Text("Joined", comment: "Row label: when this phone joined the group.")
                    }
                }
            } header: {
                Text("About", comment: "Section header on a group page.")
            }
        }
    }

    @ViewBuilder
    private var destructiveSection: some View {
        let offersClear = conversation != nil
        let offersLeave = group.joinedPhone && actions.leave != nil
        if offersClear || offersLeave {
            Section {
                if offersClear {
                    Button(role: .destructive) {
                        showsClearDialog = true
                    } label: {
                        Label {
                            Text("Clear Messages…", comment: "Button: erase this group's chat history on this phone.")
                        } icon: {
                            Image(systemName: "trash")
                        }
                    }
                    .disabled(messageCount == 0)
                    .accessibilityIdentifier("group.clearMessages")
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
                        Text("Erased from this phone only. Everyone else in the group keeps their copy.", comment: "Confirmation message for clearing a group's chat.")
                    }
                }
                if offersLeave {
                    Button(role: .destructive) {
                        showsLeaveDialog = true
                    } label: {
                        Label {
                            Text("Leave Group…", comment: "Button: leave this group on this phone.")
                        } icon: {
                            Image(systemName: "rectangle.portrait.and.arrow.right")
                        }
                    }
                    .accessibilityIdentifier("group.leave")
                    .confirmationDialog(
                        Text(verbatim: group.leaveTitle),
                        isPresented: $showsLeaveDialog,
                        titleVisibility: .visible
                    ) {
                        Button(role: .destructive) {
                            Task { await leave() }
                        } label: {
                            Text("Leave Group", comment: "Confirms leaving a group.")
                        }
                        Button(role: .cancel) {} label: { Text("Cancel", comment: "Cancels a confirmation.") }
                    } message: {
                        Text(verbatim: group.leaveMessage)
                    }
                }
            }
        }
    }

    // MARK: Actions

    private static var notChangedTitle: String {
        String(localized: "Group Not Changed", comment: "Alert title: a group's alias, region, hops or notifications were not saved.")
    }

    /// Store what is in the name field, after the save before it.
    private func commitName() {
        let previous = lastNameSave
        lastNameSave = Task {
            await previous?.value
            await saveName()
        }
    }

    /// Store what is in the name field, blank meaning no name of our own.
    ///
    /// Called on every commit—submitting and leaving the field both—so it
    /// returns early when nothing moved.
    private func saveName() async {
        guard let setAlias = actions.setAlias else { return }
        let sent = nameDraft
        let trimmed = sent.trimmingCharacters(in: .whitespacesAndNewlines)
        let newAlias = trimmed.isEmpty ? nil : trimmed
        guard newAlias != currentAlias else { return }
        let saved = await $failure.attempt(Self.notChangedTitle) {
            try await setAlias(group, newAlias)
        }
        if saved {
            currentAlias = newAlias
        }
        // Typing that went on during the save is newer than either answer,
        // and is left alone.
        guard nameDraft == sent else { return }
        // Saved, the field takes the trimmed name. Not saved, it goes back
        // to what the group is actually called.
        nameDraft = currentAlias ?? ""
    }

    private func setNotifications(_ enabled: Bool) async {
        guard let set = actions.setNotifications else { return }
        pendingNotifications = enabled
        notificationWrites += 1
        await $failure.attempt(Self.notChangedTitle) { try await set(group, enabled) }
        notificationWrites -= 1
        // The lists have reloaded by now, so the switch follows them again:
        // the new value, or the old one when the write did not happen.
        if notificationWrites == 0 {
            pendingNotifications = nil
        }
    }

    private func openConversation() async {
        guard let enter = actions.enterConversation, !isOpeningConversation else { return }
        isOpeningConversation = true
        defer { isOpeningConversation = false }
        await $failure.attempt(String(localized: "Conversation Unavailable", comment: "Alert title.")) {
            try await enter(group)
        }
    }

    private func makeInvitation() async {
        guard let make = actions.invitation, !isMakingInvitation else { return }
        isMakingInvitation = true
        defer { isMakingInvitation = false }
        await $failure.attempt(String(localized: "Invitation Unavailable", comment: "Alert title: a group's invitation could not be made.")) {
            invitation = GroupInvitation(uri: try await make(group))
        }
    }

    private func clearMessages() async {
        guard let conversation else { return }
        await $failure.attempt(ChatMessageActions.messagesNotClearedTitle) {
            try await messageActions.clearMessages(conversation.conversationAddress)
        }
        messageCount = await messageActions.countMessages(conversation.conversationAddress)
    }

    private func leave() async {
        guard let leave = actions.leave else { return }
        let left = await $failure.attempt(String(localized: "Group Not Left", comment: "Alert title: leaving a group failed.")) {
            try await leave(group)
        }
        if left { dismiss() }
    }
}

/// What a group page offers to do with its group, as tiles under the name.
private enum GroupVerb: Hashable {
    case chat
    case invite

    var title: LocalizedStringResource {
        switch self {
        case .chat:
            LocalizedStringResource("Chat", comment: "Tile: open the group's chat.")
        case .invite:
            LocalizedStringResource("Invite", comment: "Tile: invite someone to the group. A verb.")
        }
    }

    var systemImage: String {
        switch self {
        case .chat: "message.fill"
        case .invite: "person.badge.plus"
        }
    }

    var accessibilityIdentifier: String {
        switch self {
        case .chat: "group.tile.chat"
        case .invite: "group.tile.invite"
        }
    }
}

private struct GroupInvitation: Identifiable {
    let id = UUID()
    let uri: String
}

extension GroupRuleTint {
    var color: Color {
        switch self {
        case .orange: .orange
        case .blue: .blue
        case .green: .green
        }
    }
}

/// The three facts people check about a group, side by side: when it last
/// spoke, where its messages are confined, and how far they flood.
///
/// Region and Hops open the Routing screen. A region or hop limit the
/// protocol fixes cannot be changed there, so its cell opens nothing.
struct GroupGlanceStrip: View {
    let lastMessage: Date?
    let regionText: String?
    let hopsText: String
    let openRouting: (() -> Void)?
    let regionIsFixed: Bool
    let hopsAreFixed: Bool

    var body: some View {
        HStack(spacing: 0) {
            GlanceCell(title: LocalizedStringResource("Last Message", comment: "Strip label: when the group's newest message was sent or heard. Keep short.")) {
                if let lastMessage {
                    AgeText(since: lastMessage)
                } else {
                    GlanceDash()
                }
            }
            .accessibilityIdentifier("group.strip.lastMessage")
            Divider().padding(.vertical, 12)
            routingCell(
                title: LocalizedStringResource("Region", comment: "Strip label: the region a group's messages are confined to. Keep short."),
                opens: openRouting != nil && !regionIsFixed
            ) {
                if let regionText {
                    Text(verbatim: regionText)
                } else {
                    GlanceDash()
                }
            }
            .accessibilityIdentifier("group.strip.region")
            Divider().padding(.vertical, 12)
            routingCell(
                title: LocalizedStringResource("Hops", comment: "Strip label: how many hops a group's messages may flood. Keep short."),
                opens: openRouting != nil && !hopsAreFixed
            ) {
                Text(verbatim: hopsText)
            }
            .accessibilityIdentifier("group.strip.hops")
        }
        .glanceStrip()
    }

    @ViewBuilder
    private func routingCell<Value: View>(
        title: LocalizedStringResource,
        opens: Bool,
        @ViewBuilder value: () -> Value
    ) -> some View {
        let cell = GlanceCell(title: title) {
            GlanceLinkValue(opens: opens, value: value)
        }
        // A cell that opens nothing is a plain readout, not a disabled
        // button: dimmed, a fixed hop limit would read as unavailable.
        if opens {
            Button {
                openRouting?()
            } label: {
                cell.contentShape(Rectangle())
            }
            .buttonStyle(.plain)
        } else {
            cell
        }
    }
}

/// Where a group's messages are confined and how far they flood.
///
/// Saves as it goes, with no Save button: on Return, when the field loses
/// focus, on a hop choice, and on the way out. Only a change is sent.
struct GroupRoutingScreen: View {
    let group: GroupSummary
    let actions: GroupActions
    /// Where a save that fails after the screen has closed is reported: the
    /// page underneath, which is still on screen.
    let reportFailure: (FailureNotice) -> Void

    @State private var region: String
    @State private var maxFloodHops: Int
    /// Whether the field holds the stored region yet. Until it does, an
    /// empty field means "not read", not "no region", so nothing is saved.
    @State private var regionLoaded: Bool
    /// What was last stored, so only a change is sent.
    @State private var savedRegionText: String
    @State private var savedRegionCode: Data?
    @State private var savedHops: Int
    @State private var regionProblem: String?
    /// The latest save. Each waits for the one before it, so the saves reach
    /// the core in the order the edits were made.
    @State private var lastSave: Task<Void, Never>?
    @State private var isOnScreen = true
    @State private var failure: FailureNotice?
    @FocusState private var isRegionFocused: Bool

    /// `regionText` is the stored region as the page already read it, or nil
    /// when it has not.
    init(
        group: GroupSummary,
        regionText: String?,
        actions: GroupActions,
        reportFailure: @escaping (FailureNotice) -> Void
    ) {
        self.group = group
        self.actions = actions
        self.reportFailure = reportFailure
        let text = group.regionCode == nil ? "" : (regionText ?? "")
        _region = State(initialValue: text)
        _savedRegionText = State(initialValue: text)
        _savedRegionCode = State(initialValue: group.regionCode)
        _regionLoaded = State(initialValue: group.regionCode == nil || regionText != nil)
        // 0 stands for "unset", which is the protocol's own default rather
        // than a hop count this group chose.
        let hops = group.maxFloodHops ?? 0
        _maxFloodHops = State(initialValue: hops)
        _savedHops = State(initialValue: hops)
    }

    var body: some View {
        Form {
            if group.takesRegion {
                regionSection
            }
            hopsSection
        }
        .navigationTitle(Text("Routing", comment: "Title of the screen that sets a group's region and hop limit."))
        .navigationBarTitleDisplayMode(.inline)
        .task {
            guard !regionLoaded, let code = group.regionCode,
                  let text = await actions.describeRegion?(code)
            else { return }
            region = text
            savedRegionText = text
            regionLoaded = true
        }
        .onDisappear {
            isOnScreen = false
            save()
        }
        .failureAlert($failure)
    }

    private var regionSection: some View {
        Section {
            TextField(text: $region) {
                Text("None", comment: "Placeholder in a group's region field: no region.")
            }
            .textInputAutocapitalization(.characters)
            .autocorrectionDisabled()
            .submitLabel(.done)
            .focused($isRegionFocused)
            .disabled(!regionLoaded)
            .onSubmit { save() }
            .onChange(of: isRegionFocused) { _, focused in
                if !focused { save() }
            }
            .accessibilityIdentifier("group.routing.region")
        } header: {
            Text("Region", comment: "Section header: the region a group's messages are confined to.")
        } footer: {
            if let regionProblem {
                Text(regionProblem).foregroundStyle(.red)
            } else {
                Text("A code like SJC or WA.", comment: "Footer under a group's region field.")
            }
        }
    }

    private var hopsSection: some View {
        Section {
            if let fixed = group.protocolMaxFloodHops {
                // Fixed by the protocol for this group, so it is shown
                // and not offered.
                LabeledContent {
                    Text(fixed.formatted())
                } label: {
                    Text("Fixed", comment: "Row label: a hop limit the protocol sets for this group.")
                }
            } else {
                hopChoice(0) {
                    Text("Default", comment: "Hop limit choice: the group sets no limit of its own.")
                }
                ForEach(1...Int(CoreLimits.current.maxFloodHops), id: \.self) { hops in
                    hopChoice(hops) {
                        Text(hops.formatted())
                    }
                }
            }
        } header: {
            Text("Maximum Hops", comment: "Section header: how many hops a group's messages may flood.")
        }
    }

    private func hopChoice<Label: View>(_ hops: Int, @ViewBuilder label: () -> Label) -> some View {
        Button {
            guard maxFloodHops != hops else { return }
            maxFloodHops = hops
            save()
        } label: {
            HStack {
                label()
                    .foregroundStyle(.primary)
                Spacer()
                if maxFloodHops == hops {
                    Image(systemName: "checkmark")
                        .foregroundStyle(.tint)
                        .accessibilityHidden(true)
                }
            }
            .contentShape(Rectangle())
        }
        .accessibilityAddTraits(maxFloodHops == hops ? .isSelected : [])
    }

    /// Save the region and hop limit as the fields now hold them, after the
    /// save before it.
    private func save() {
        let previous = lastSave
        lastSave = Task {
            await previous?.value
            await saveRouting()
        }
    }

    private static var notChangedTitle: String {
        String(localized: "Group Not Changed", comment: "Alert title: a group's alias, region, hops or notifications were not saved.")
    }

    /// A failure goes on this screen while it is up, and on the page
    /// underneath once it has closed.
    private func show(_ notice: FailureNotice) {
        if isOnScreen {
            failure = notice
        } else {
            reportFailure(notice)
        }
    }

    private func saveRouting() async {
        guard regionLoaded else { return }
        let trimmedRegion = region.trimmingCharacters(in: .whitespacesAndNewlines)
        let regionChanged = trimmedRegion != savedRegionText
        guard regionChanged || maxFloodHops != savedHops else { return }

        // An unreadable region keeps the stored one, so a hop choice made
        // alongside it is still saved.
        var regionCode = savedRegionCode
        var unreadable = false
        if regionChanged {
            if trimmedRegion.isEmpty {
                regionCode = nil
            } else if let parsed = await actions.parseRegion?(trimmedRegion) {
                regionCode = parsed
            } else {
                unreadable = true
            }
        }
        let problem = String(
            localized: "That is not a region. Use a short code like SJC or WA, a name your mesh has agreed on, or a raw 0xXXXX code.",
            comment: "A group's region field holds text that names no region."
        )
        regionProblem = unreadable ? problem : nil
        if unreadable, !isOnScreen {
            show(FailureNotice(title: Self.notChangedTitle, message: problem))
        }

        // A protocol-fixed ceiling is not stored: it follows from the group
        // and its region, so persisting a copy would let the two drift apart.
        let hops = group.protocolMaxFloodHops == nil && maxFloodHops != 0
            ? maxFloodHops
            : nil
        guard regionCode != savedRegionCode || maxFloodHops != savedHops,
              let setRouting = actions.setRouting
        else { return }
        do {
            try await setRouting(group, regionCode, hops)
        } catch {
            show(FailureNotice(Self.notChangedTitle, error))
            return
        }
        savedRegionCode = regionCode
        savedHops = maxFloodHops
        guard !unreadable else { return }
        // Adopt the canonical rendering so the field shows the code the mesh
        // actually carries, not only what was typed.
        var canonical = trimmedRegion
        if let regionCode, let described = await actions.describeRegion?(regionCode) {
            canonical = described
        }
        savedRegionText = canonical
        if region.trimmingCharacters(in: .whitespacesAndNewlines) == trimmedRegion {
            region = canonical
        }
    }
}

/// A group's invitation, to hand to someone else: as a QR code to scan, as
/// text to copy, or through the system share sheet.
///
/// A private invitation is key material, so what it grants is said first,
/// above the code.
struct GroupInviteSheet: View {
    let group: GroupSummary
    let invitation: String

    @Environment(\.dismiss) private var dismiss
    @Environment(\.showTransientNotice) private var showTransientNotice

    var body: some View {
        NavigationStack {
            Form {
                if group.invitationIsSecret {
                    Section {
                        Label {
                            Text("Anyone with this code joins and can read and send as any member.", comment: "Warning above a private group's invitation.")
                        } icon: {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .foregroundStyle(.orange)
                        }
                    }
                }
                Section {
                    VStack(spacing: 16) {
                        HStack(spacing: 12) {
                            GroupAvatar(group: group, size: 36)
                            Text(verbatim: group.title)
                                .font(.headline)
                        }
                        IdentityQRCodeView(uri: invitation)
                        Text(verbatim: invitation)
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)
                            .textSelection(.enabled)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 8)
                }
                Section {
                    Button {
                        UIPasteboard.general.string = invitation
                        showTransientNotice(
                            group.invitationIsSecret
                                ? LocalizedStringResource("Invitation copied", comment: "Brief notice after a private group's invitation was copied.")
                                : LocalizedStringResource("Link copied", comment: "Brief notice after a public group's link was copied.")
                        )
                    } label: {
                        Label {
                            if group.invitationIsSecret {
                                Text("Copy Invitation", comment: "Button: copy a private group's invitation.")
                            } else {
                                Text("Copy Link", comment: "Button: copy a public group's link.")
                            }
                        } icon: {
                            Image(systemName: "doc.on.doc")
                        }
                    }
                    .accessibilityIdentifier("group.invite.copy")
                    ShareLink(item: invitation) {
                        Label {
                            Text("Share…", comment: "Button: open the system share sheet for a group's invitation.")
                        } icon: {
                            Image(systemName: "square.and.arrow.up")
                        }
                    }
                    .accessibilityIdentifier("group.invite.system")
                }
            }
            .navigationTitle(Text("Invite to \(group.title)", comment: "Title of the sheet that shares a group's invitation. The placeholder is the group's name."))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button {
                        dismiss()
                    } label: {
                        Text("Done", comment: "Closes a sheet.")
                    }
                }
            }
        }
        .transientNoticePresenter()
    }
}

#Preview {
    NavigationStack {
        GroupDetailView(
            group: GroupSummary(
                id: UUID(),
                kind: .privateKey,
                canonicalName: nil,
                name: "Trail Crew",
                alias: nil,
                groupHintHex: "0a3c",
                tint: Data([0x0a, 0x3c, 0x91]),
                regionCode: nil,
                maxFloodHops: 3,
                joinedPhone: true,
                notificationsEnabled: false,
                joinedAt: .now
            ),
            actions: .unavailable
        )
    }
}
