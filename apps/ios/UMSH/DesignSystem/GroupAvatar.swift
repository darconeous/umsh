import SwiftUI
import UIKit

/// A group's badge: a rounded square, initialed from its name and colored
/// from its key.
///
/// The square distinguishes a group from a peer's circular avatar at a
/// glance. Colors and lettering come from `AvatarStyle`, shared with the
/// UIKit rendering that notifications need.
struct GroupAvatar: View {
    let group: GroupSummary
    var size: CGFloat = 44

    var body: some View {
        let style = group.avatarStyle

        VStack(spacing: size * style.lineSpacingRatio) {
            ForEach(Array(style.lines.enumerated()), id: \.offset) { _, line in
                Text(line)
            }
        }
        .font(.system(size: size * style.fontRatio, weight: .semibold, design: .rounded))
        .lineLimit(1)
        .minimumScaleFactor(0.7)
        .foregroundStyle(style.textColor)
        .frame(width: size, height: size)
        .background(
            style.fillColor,
            in: RoundedRectangle(cornerRadius: size * 0.25, style: .continuous)
        )
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Group \(group.title)")
    }
}

#Preview {
    func group(
        _ name: String?,
        canonical: String? = nil,
        tint: [UInt8] = [0x3A, 0x8F, 0xD2]
    ) -> GroupSummary {
        GroupSummary(
            id: UUID(),
            kind: canonical == nil ? .privateKey : .builtin,
            canonicalName: canonical,
            name: name,
            alias: nil,
            groupHintHex: "0a3c",
            tint: Data(tint),
            regionCode: nil,
            maxFloodHops: nil,
            joinedPhone: true,
            notificationsEnabled: false,
            joinedAt: .now
        )
    }

    return HStack(spacing: 12) {
        GroupAvatar(group: group("Public", canonical: "public"))
        GroupAvatar(group: group("EMERGENCY", canonical: "emergency"))
        GroupAvatar(group: group("Trail Crew"))
        GroupAvatar(group: group("North Ridge Search Team"))
        GroupAvatar(group: group(nil))
    }
    .padding()
}
