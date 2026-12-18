import SwiftUI

/// One peer's identity and contextual details, shared by every node list.
/// Screens own navigation, selection, menus, and the wording of their details.
struct PeerRow<TitleAccessory: View, Trailing: View>: View {
    let hint: MeshNodeHint?
    let shape: PeerAvatarShape
    let title: String
    let subtitle: String?
    let size: IdentityRowSize
    let showsFavoriteStar: Bool
    let isStale: Bool
    private let titleAccessory: TitleAccessory
    private let trailing: Trailing

    init(
        hint: MeshNodeHint?,
        shape: PeerAvatarShape,
        title: String,
        subtitle: String? = nil,
        size: IdentityRowSize = .standard,
        showsFavoriteStar: Bool = false,
        isStale: Bool = false,
        @ViewBuilder titleAccessory: () -> TitleAccessory = { EmptyView() },
        @ViewBuilder trailing: () -> Trailing = { EmptyView() }
    ) {
        self.hint = hint
        self.shape = shape
        self.title = title
        self.subtitle = subtitle
        self.size = size
        self.showsFavoriteStar = showsFavoriteStar
        self.isStale = isStale
        self.titleAccessory = titleAccessory()
        self.trailing = trailing()
    }

    init(
        peer: PeerSummary,
        subtitle: String? = nil,
        size: IdentityRowSize = .standard,
        showsFavoriteStar: Bool = false
    ) where TitleAccessory == EmptyView, Trailing == EmptyView {
        self.init(
            hint: peer.identity.hint,
            shape: peer.avatarShape,
            title: peer.displayName,
            subtitle: subtitle,
            size: size,
            showsFavoriteStar: showsFavoriteStar
        )
    }

    var body: some View {
        IdentityRowLayout {
            Group {
                if let hint {
                    PeerAvatar(hint: hint, shape: shape, diameter: size.avatarDiameter, showsFavoriteStar: showsFavoriteStar)
                } else {
                    Image(systemName: "person.crop.circle.badge.questionmark")
                        .font(.system(size: size.avatarDiameter * 0.62))
                        .foregroundStyle(.secondary)
                        .frame(width: size.avatarDiameter, height: size.avatarDiameter)
                        .accessibilityLabel("Unknown node hint")
                }
            }
            .opacity(isStale ? 0.5 : 1)
        } title: {
            HStack(spacing: IdentityPresentation.accessorySpacing) {
                Text(title)
                titleAccessory
            }
        } subtitle: {
            if let subtitle { Text(subtitle) }
        } trailing: {
            trailing
        }
        .modifier(IdentityRowStyle(isStale: isStale))
    }
}

/// A node not heard for a while, grayed. Any other row sets no style of its
/// own, so a list can draw a selected row's text in white over the
/// selection, as a Mac sidebar does; an explicit color would keep it dark.
/// A row used as a button's label wants a plain button, which leaves the
/// label untinted.
struct IdentityRowStyle: ViewModifier {
    var isStale = false
    func body(content: Content) -> some View {
        if isStale {
            content.foregroundStyle(.secondary)
        } else {
            content
        }
    }
}

/// A node known by a repeater hint, drawn the way a neighbor listing draws a
/// node: the node the hint most plausibly names, with its name and avatar,
/// else the hint and a gray hexagon. Screens own navigation around it.
///
/// A hint that names no known node offers to ask the node behind it who it
/// is, wherever the screen can say how to reach it.
struct RepeaterHintRow: View {
    let hint: MeshRepeaterHint
    /// The node the hint names, from `RepeaterHintNaming.match` or a choice.
    let named: PeerSummary?
    /// Lines of the screen's own after the hint.
    var detail: [String] = []
    /// Sends the identity request for an unmatched hint.
    var discover: HintDiscoveryButton.Ask? = nil

    var body: some View {
        // A named node's title is its name, so the hint moves to the detail;
        // an unnamed one is titled by the hint.
        let hintLabel = String(
            localized: "Repeater hint \(hint.text)",
            comment: "A repeater known only by the short hint a route carries. The placeholder is the hint, such as 7N*."
        )
        let lines = (named == nil ? [] : [hintLabel]) + detail
        PeerRow(
            hint: named?.identity.hint ?? MeshNodeHint(bytes: hint.bytes, text: hint.text),
            shape: named?.avatarShape ?? .hexagon,
            title: named?.displayName ?? hintLabel,
            subtitle: lines.isEmpty ? nil : lines.joined(separator: " · "),
            size: .compact,
            showsFavoriteStar: named?.isFavorite == true,
            trailing: {
                if named == nil, let discover {
                    HintDiscoveryButton(ask: discover)
                }
            }
        )
    }
}

/// Ask the node behind a hint no known node matches who it is: the trailing
/// control of every row that shows such a hint.
struct HintDiscoveryButton: View {
    /// Sends the identity request, returning once the radio took it.
    typealias Ask = () async throws -> Void

    let ask: Ask

    /// How long an ask is shown as outstanding. A hint-filtered request is
    /// answered at once, since only one node matches, so what is left is the
    /// round trip over a few hops. A timed state rather than one cleared by a
    /// reply, so a lost answer does not claim one is still coming.
    static let wait: Duration = .seconds(15)

    @State private var asked = false
    /// Set while the ask is on its way to the radio, so a second tap does
    /// not become a second request on the air.
    @State private var isSending = false
    @State private var failure: FailureNotice?

    var body: some View {
        if asked {
            ProgressView()
                .controlSize(.small)
                .accessibilityLabel("Waiting for a reply")
        } else {
            Button {
                guard !isSending else { return }
                isSending = true
                Task {
                    // Marked only once the radio has it, so the spinner never
                    // claims an ask that never went out.
                    let sent = await $failure.attempt(
                        String(localized: "Not Sent", comment: "Alert title: a request could not go out.")
                    ) {
                        try await ask()
                    }
                    isSending = false
                    guard sent else { return }
                    asked = true
                    try? await Task.sleep(for: Self.wait)
                    asked = false
                }
            } label: {
                Label("Discover", systemImage: "magnifyingglass")
                    .labelStyle(.iconOnly)
                    // The trailing slot's caption size is too small a target.
                    .font(.body)
            }
            .buttonStyle(.borderless)
            .disabled(isSending)
            // A row's trailing slot is drawn as secondary text; this is a
            // control.
            .foregroundStyle(.tint)
            .failureAlert($failure)
        }
    }
}
