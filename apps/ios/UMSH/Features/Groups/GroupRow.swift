import SwiftUI

struct GroupRow: View {
    let group: GroupSummary

    var body: some View {
        GroupIdentityRow(group: group, showsMutedState: true) {
            (Text(group.kindLabel + " ")
                + Text(group.groupHintHex).monospaced())
        }
    }
}
