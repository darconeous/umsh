import SwiftUI

/// The Groups tab: which groups this identity has joined, and the ways in.
///
/// A group is a shared key, so this list is membership, not a directory—
/// nothing here was discovered over the air, and nothing on the air can add to
/// it. `public` and `EMERGENCY` are seeded joined; leaving either keeps the key
/// so the join sheet can offer it back, but this list shows only what the user
/// is actually in.
struct GroupsView: View {
    let groups: [GroupSummary]
    var groupConversations: [GroupConversationSummary] = []
    let actions: GroupActions
    var messageActions: ChatMessageActions = .unavailable

    @State private var showsJoin = false
    @State private var showsCreate = false
    @State private var pendingLeave: GroupSummary?
    @State private var failure: FailureNotice?

    var body: some View {
        List {
            if joined.isEmpty {
                emptyState
            } else {
                // No section header: everything listed here is joined, which
                // the tab already says.
                Section {
                    ForEach(joined) { group in
                        NavigationLink {
                            GroupDetailView(
                                group: group,
                                groups: groups,
                                groupConversations: groupConversations,
                                actions: actions,
                                messageActions: messageActions
                            )
                        } label: {
                            GroupRow(group: group)
                        }
                        .swipeActions(edge: .trailing) {
                            // Not role: .destructive—that role animates the
                            // row away on the tap, and this button only asks.
                            // The row must stand still behind the
                            // confirmation.
                            Button {
                                pendingLeave = group
                            } label: {
                                Label("Leave", systemImage: "trash")
                            }
                            .tint(.red)
                        }
                    }
                }
            }
        }
        // See the note in PeersView: leaving a group changes storage, and
        // the published reload needs an animated transaction to slide the
        // row out rather than blink it away.
        .animation(UMSHAnimation.list, value: groups)
        .navigationTitle("Groups")
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Menu {
                    Button("Join Group…") { showsJoin = true }
                    Button("New Private Group…") { showsCreate = true }
                } label: {
                    Label("Add group", systemImage: "plus")
                }
                .disabled(actions.join == nil)
            }
        }
        .sheet(isPresented: $showsJoin) {
            NavigationStack {
                GroupJoinView(actions: actions, rejoinable: suggested)
            }
            .presentationSizing(.form)
        }
        .sheet(isPresented: $showsCreate) {
            NavigationStack {
                GroupCreateView(actions: actions)
            }
            .presentationSizing(.form)
        }
        .confirmationDialog(
            pendingLeave?.leaveTitle ?? "",
            isPresented: Binding(
                get: { pendingLeave != nil },
                set: { if !$0 { pendingLeave = nil } }
            ),
            titleVisibility: .visible
        ) {
            Button("Leave Group", role: .destructive) {
                if let group = pendingLeave, let leave = actions.leave {
                    Task {
                        await $failure.attempt(Self.notLeftTitle) { try await leave(group) }
                    }
                }
                pendingLeave = nil
            }
            Button("Cancel", role: .cancel) { pendingLeave = nil }
        } message: {
            if let group = pendingLeave {
                Text(verbatim: group.leaveMessage)
            }
        }
        .failureAlert($failure)
    }

    private static var notLeftTitle: String {
        String(localized: "Group Not Left", comment: "Alert title: leaving a group failed.")
    }

    private var joined: [GroupSummary] {
        groups.filter(\.joinedPhone)
    }

    /// Built-in groups the user has left, offered again only inside the join
    /// sheet. Leaving one is a decision, and the list this tab shows is what
    /// the user is actually in—not a standing invitation to reconsider.
    private var suggested: [GroupSummary] {
        groups.filter { $0.kind == .builtin && !$0.joinedPhone }
    }

    private var emptyState: some View {
        ContentUnavailableView {
            Label("No Groups", systemImage: "number")
        } description: {
            Text("A group is a shared key. Join one by name if it is public, or with an invitation if it is private.")
        } actions: {
            Button("Join Group…") { showsJoin = true }
                .buttonStyle(.borderedProminent)
            Button("New Private Group…") { showsCreate = true }
        }
    }

}

#Preview {
    NavigationStack {
        GroupsView(
            groups: [
                GroupSummary(
                    id: UUID(),
                    kind: .builtin,
                    canonicalName: "public",
                    name: "Public",
                    alias: nil,
                    groupHintHex: "7f21",
                    tint: Data([0x7f, 0x21, 0xC4]),
                    regionCode: nil,
                    maxFloodHops: 5,
                    joinedPhone: true,
                    notificationsEnabled: false,
                    joinedAt: .now
                ),
                GroupSummary(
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
                    notificationsEnabled: true,
                    joinedAt: .now
                ),
            ],
            actions: .unavailable
        )
    }
}
