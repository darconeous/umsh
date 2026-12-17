import SwiftUI

/// What stands at a tear: the words for a missing part, which ask for it
/// where it may still be had, or a spinner while it is on its way.
struct GapLabel: View {
    let gap: MessageGap
    /// Ask for the message's missing parts, while they can be.
    var onRequest: (() -> Void)?

    var body: some View {
        Group {
            switch gap {
            case .coming:
                // Measured as the label that asks, so the message keeps its
                // size when one gives way to the other.
                request
                    .hidden()
                    .overlay { ProgressView().controlSize(.small) }
                    .accessibilityElement(children: .ignore)
                    .accessibilityLabel(String(
                        localized: "Waiting for a missing part",
                        comment: "Spinner inside a message that came in part, where a part of it is still to come."
                    ))
            case .missing, .unavailable:
                if gap == .missing, let onRequest {
                    Button(action: onRequest) {
                        request
                            .foregroundStyle(.tint)
                            // A finger's height, over the padding on either
                            // side.
                            .contentShape(Rectangle().inset(by: -14))
                    }
                    .buttonStyle(.plain)
                    .accessibilityHint(Text(
                        "Asks for the missing parts",
                        comment: "Accessibility hint on a message's Part Missing label."
                    ))
                    .accessibilityIdentifier("part-request")
                } else {
                    words.foregroundStyle(.secondary)
                }
            }
        }
        .font(.caption.weight(.medium))
        .multilineTextAlignment(.center)
    }

    private var request: some View {
        HStack(spacing: 3) {
            Image(systemName: "arrow.down")
            words
        }
    }

    private var words: some View {
        Text("Part Missing", comment: "Inside a message that came in part, where a part of it never arrived.")
    }
}

/// The tear at a gap in status text, which has no bubble to tear.
struct TearLine: Shape {
    static let lineWidth: CGFloat = 1.5
    static let height = BubbleShape.toothDepth + lineWidth

    func path(in rect: CGRect) -> Path {
        let line = rect.insetBy(dx: Self.lineWidth / 2, dy: Self.lineWidth / 2)
        var path = Path()
        path.addLines(BubbleShape.tear(from: line.minX, to: line.maxX, at: line.minY))
        return path.strokedPath(StrokeStyle(lineWidth: Self.lineWidth, lineJoin: .round))
    }
}

/// What a row of a ``TornStack`` is to it.
enum TornStackRow: LayoutValueKey {
    static let defaultValue = TornStackRow.text

    /// Sets the width, at the leading edge.
    case text
    /// As wide as the stack, whose width allows for its ideal one.
    case stretched
    /// Centered, and kept a little apart from the rows around it.
    case gap
    /// Behind every row from here to the next gap.
    case fill
}

/// The pieces of a message that came in part, one under another and all as
/// wide as the widest of them.
///
/// As in ``ReplyStack``, each text is offered the bubble's width alone, and
/// what is drawn behind it is sized only once the width is settled.
struct TornStack: Layout {
    static let gapSpacing: CGFloat = 2

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let ideal = subviews.map { subview in
            switch subview[TornStackRow.self] {
            case .text, .gap:
                subview.sizeThatFits(ProposedViewSize(width: proposal.width, height: nil)).width
            case .stretched: subview.sizeThatFits(.unspecified).width
            case .fill: CGFloat.zero
            }
        }.max() ?? 0
        let width = min(ideal, proposal.width ?? .infinity)
        return CGSize(width: width, height: frames(of: subviews, width: width).map(\.maxY).max() ?? 0)
    }

    func placeSubviews(
        in bounds: CGRect,
        proposal: ProposedViewSize,
        subviews: Subviews,
        cache: inout ()
    ) {
        for (subview, frame) in zip(subviews, frames(of: subviews, width: bounds.width)) {
            subview.place(
                at: CGPoint(x: bounds.minX + frame.minX, y: bounds.minY + frame.minY),
                proposal: ProposedViewSize(
                    width: bounds.width,
                    height: subview[TornStackRow.self] == .text ? nil : frame.height
                )
            )
        }
    }

    private func frames(of subviews: Subviews, width: CGFloat) -> [CGRect] {
        var frames: [CGRect] = []
        var fill: Int?
        var y: CGFloat = 0
        for (index, subview) in subviews.enumerated() {
            let row = subview[TornStackRow.self]
            if row == .gap {
                fill = nil
                if y > 0 { y += Self.gapSpacing }
            }
            guard row != .fill else {
                fill = index
                frames.append(CGRect(x: 0, y: y, width: width, height: 0))
                continue
            }
            var size = subview.sizeThatFits(ProposedViewSize(width: width, height: nil))
            // Whole points, so that every text starts on a pixel: SwiftUI
            // rounds the frame of one that does not, and a `UITextView` left
            // a fraction short drops its last line.
            size.height.round(.up)
            let x = row == .gap ? (width - size.width) / 2 : 0
            frames.append(CGRect(origin: CGPoint(x: x, y: y), size: size))
            y += size.height
            if let fill { frames[fill].size.height = y - frames[fill].minY }
            if row == .gap, index < subviews.count - 1 { y += Self.gapSpacing }
        }
        return frames
    }
}
