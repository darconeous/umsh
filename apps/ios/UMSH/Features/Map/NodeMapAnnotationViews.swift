import MapKit
import SwiftUI

/// One node drawn on a map: its reported cell, when wanted, and its marker
/// at the coordinate. Shared by the Map tab and a peer page's map, so a node
/// looks the same on both.
struct MapNodeContent: MapContent {
    let node: MapNode
    var isSelected = false
    /// Whether to shade the cell the node's location names.
    var drawsCell = false

    var body: some MapContent {
        if drawsCell, let cellMeters = node.cellMeters {
            MapCircle(center: node.coordinate, radius: cellMeters / 2)
                .foregroundStyle(Color.accentColor.opacity(0.12))
                .stroke(Color.accentColor.opacity(0.45), lineWidth: 1)
        }
        Annotation(node.displayName, coordinate: node.coordinate, anchor: .bottom) {
            MapNodeMarker(node: node, isSelected: isSelected)
        }
        .tag(node.id)
        .annotationTitles(.hidden)
    }
}

/// A node's marker: its avatar, in a ring, over a small tail that points at
/// the coordinate.
///
/// Nothing here says a location is true. The affirmative case draws no badge,
/// because a signature that verifies is evidence about who wrote the claim
/// and none at all about whether it is accurate—only the unattributable
/// case is marked, and only because it means nobody vouched for the claim.
///
/// A position a repeater reported for one of its neighbors is drawn with a
/// dashed ring and a small antenna: second-hand, and said so, without the
/// warning that means nobody vouched for it—the repeater did.
struct MapNodeMarker: View {
    let node: MapNode
    let isSelected: Bool

    private var diameter: CGFloat { isSelected ? 44 : 34 }

    var body: some View {
        VStack(spacing: -2) {
            PeerAvatar(
                hint: node.hint,
                shape: node.avatarShape,
                diameter: diameter,
                showsFavoriteStar: node.isFavorite
            )
            .padding(3)
            .background(.background, in: PeerAvatarOutline(node.avatarShape))
            .overlay {
                if node.isReported {
                    PeerAvatarOutline(node.avatarShape).strokeBorder(
                        isSelected ? Color.accentColor : Color.secondary,
                        style: StrokeStyle(lineWidth: isSelected ? 2.5 : 1.5, dash: [4, 3])
                    )
                } else {
                    PeerAvatarOutline(node.avatarShape)
                        .strokeBorder(isSelected ? Color.accentColor : .clear, lineWidth: 2.5)
                }
            }
            .overlay(alignment: .bottomTrailing) {
                if !node.isAttributable {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .font(.system(size: diameter * 0.30))
                        .foregroundStyle(.orange)
                        .background(Circle().fill(.background).padding(1))
                } else if node.isReported {
                    Image(systemName: "antenna.radiowaves.left.and.right")
                        .font(.system(size: diameter * 0.26, weight: .semibold))
                        .foregroundStyle(.secondary)
                        .padding(2)
                        .background(Circle().fill(.background))
                }
            }
            MarkerTail()
                .fill(.background)
                .frame(width: 10, height: 6)
        }
        .shadow(color: .black.opacity(0.25), radius: 3, y: 1)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(accessibilityLabel)
        .accessibilityAddTraits(isSelected ? [.isSelected, .isButton] : .isButton)
    }

    private var accessibilityLabel: String {
        var label = node.displayName
        if let reporter = node.reportedBy {
            label += ", reported by \(reporter.displayName)"
        }
        if !node.isAttributable {
            label += ", location unverified"
        }
        return label
    }
}

/// The operator's own position.
///
/// Deliberately not a blue dot. The fix belongs to the companion radio, and a
/// blue dot is the system's way of saying "this phone is here"—a claim this
/// app is not yet in a position to make.
struct MapSelfPositionMarker: View {
    var body: some View {
        Image(systemName: "antenna.radiowaves.left.and.right")
            .font(.system(size: 15, weight: .semibold))
            .foregroundStyle(.white)
            .frame(width: 32, height: 32)
            .background(Color.accentColor, in: Circle())
            .overlay { Circle().strokeBorder(.background, lineWidth: 2.5) }
            .shadow(color: .black.opacity(0.25), radius: 3, y: 1)
            .accessibilityElement(children: .ignore)
            .accessibilityLabel("This radio's position")
    }
}

/// What the map shows over a selected node where the width is regular: who
/// it is, how far, and the peer page's first verbs, so the commonest things
/// to do with a node on the map need no trip to its page.
///
/// A verb is drawn only when its action is given. A neighbor known only by a
/// hint has none: there is nothing to address.
struct MapNodeCallout: View {
    let node: MapNode
    let subtitle: String?
    var message: (() -> Void)? = nil
    var isOpeningConversation = false
    var ping: (() -> Void)? = nil
    /// Open the node's page beside the map.
    var details: (() -> Void)? = nil

    /// Room for the bubble's point under the card.
    private static let tail = CGSize(width: 24, height: 12)

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                PeerAvatar(
                    hint: node.hint,
                    shape: node.avatarShape,
                    diameter: 40,
                    showsFavoriteStar: node.isFavorite
                )
                VStack(alignment: .leading, spacing: 2) {
                    Text(verbatim: node.displayName)
                        .font(.headline)
                        .lineLimit(1)
                    if let subtitle {
                        Text(subtitle)
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                            .lineLimit(2)
                    }
                }
                Spacer(minLength: 0)
            }
            .accessibilityElement(children: .combine)
            if message != nil || ping != nil || details != nil {
                ActionTileRow {
                    if let message {
                        ActionTile(
                            title: PeerVerb.message.title,
                            systemImage: PeerVerb.message.systemImage,
                            isBusy: isOpeningConversation,
                            action: message
                        )
                    }
                    if let ping {
                        ActionTile(
                            title: PeerVerb.ping.title,
                            systemImage: PeerVerb.ping.systemImage,
                            action: ping
                        )
                    }
                    if let details {
                        ActionTile(
                            title: LocalizedStringResource(
                                "Details",
                                comment: "Tile on a map node's callout: open the node's page beside the map."
                            ),
                            systemImage: "info.circle",
                            action: details
                        )
                    }
                }
            }
        }
        .padding(14)
        .padding(.bottom, Self.tail.height)
        .frame(width: 300)
        // The tiles are the grouped style's raised cards, so the bubble is
        // the grouped background they are raised from.
        .background {
            CalloutBubble(tail: Self.tail)
                .fill(Color(uiColor: .systemGroupedBackground))
                .shadow(color: .black.opacity(0.2), radius: 10, y: 3)
        }
        .contentShape(CalloutBubble(tail: Self.tail))
    }
}

/// A card with a point at the bottom middle, aimed at what it describes.
private struct CalloutBubble: Shape {
    let tail: CGSize

    func path(in rect: CGRect) -> Path {
        let card = CGRect(
            x: rect.minX,
            y: rect.minY,
            width: rect.width,
            height: rect.height - tail.height
        )
        var point = Path()
        // Started a point inside the card, so the two never meet at a seam.
        point.move(to: CGPoint(x: rect.midX - tail.width / 2, y: card.maxY - 1))
        point.addLine(to: CGPoint(x: rect.midX, y: rect.maxY))
        point.addLine(to: CGPoint(x: rect.midX + tail.width / 2, y: card.maxY - 1))
        point.closeSubpath()
        return Path(roundedRect: card, cornerRadius: 20, style: .continuous).union(point)
    }
}

/// Counts camera moves, for views that sit over a map and must follow it.
///
/// A ``MapProxy`` answers where a coordinate is right now but has nothing
/// to observe, so a view placed with one is redrawn only when something it
/// reads changes. Reading this does that, and only for the views that read
/// it: the screen holding the map never does, so a pan redraws the callout
/// alone rather than the list beside it.
@MainActor
@Observable
final class MapCameraTicker {
    var revision = 0
}

/// Holds `content` over `coordinate` as the camera moves, its bottom edge
/// `lift` points above the coordinate. Nothing is drawn while the coordinate
/// is off the map.
///
/// An overlay rather than an `Annotation`: an annotation is drawn among the
/// other markers in an order MapKit picks, so a node further south could
/// cover the buttons, and an overlay is over every one of them.
struct MapCalloutAnchor<Content: View>: View {
    let proxy: MapProxy
    let coordinate: CLLocationCoordinate2D
    let ticker: MapCameraTicker
    /// Clears a selected marker: its avatar, ring and point.
    var lift: CGFloat = 58
    @ViewBuilder let content: () -> Content

    var body: some View {
        // Read for the dependency alone; see `MapCameraTicker`.
        let _ = ticker.revision
        GeometryReader { geometry in
            if let point = proxy.convert(coordinate, to: .local),
               geometry.frame(in: .local).contains(point)
            {
                content()
                    .fixedSize()
                    // A frame with no size, its bottom on the anchor: the
                    // content hangs up from it whatever its height.
                    .frame(width: 0, height: 0, alignment: .bottom)
                    .position(x: point.x, y: point.y - lift)
            }
        }
    }
}

/// The little point under a marker, so it reads as pinned to the coordinate
/// rather than floating over it.
private struct MarkerTail: Shape {
    func path(in rect: CGRect) -> Path {
        var path = Path()
        path.move(to: CGPoint(x: rect.minX, y: rect.minY))
        path.addLine(to: CGPoint(x: rect.maxX, y: rect.minY))
        path.addLine(to: CGPoint(x: rect.midX, y: rect.maxY))
        path.closeSubpath()
        return path
    }
}
