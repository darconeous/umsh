import SwiftUI

/// Group identity used by search and membership lists. Conversation rows
/// retain their own message preview, timestamp, and unread presentation.
struct GroupIdentityRow<Subtitle: View>: View {
    let group: GroupSummary
    var showsMutedState = false
    @ViewBuilder var subtitle: () -> Subtitle

    var body: some View {
        IdentityRowLayout {
            GroupAvatar(group: group, size: 40)
        } title: {
            HStack(spacing: IdentityPresentation.accessorySpacing) {
                Text(group.title)
                if showsMutedState && !group.notificationsEnabled && group.joinedPhone {
                    Image(systemName: "bell.slash")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .accessibilityLabel("Notifications off")
                }
            }
        } subtitle: {
            subtitle()
        } trailing: {
            EmptyView()
        }
        .modifier(IdentityRowStyle())
    }
}
