import SwiftUI
import Testing
import UMSHMobileCore
@testable import UMSH

// A message that came in part: how its pieces reach the transcript, and the
// outline each one is drawn with.

@Suite
struct MessagePieceTests {
    private static func summary(parts: MobileStoredChatPartsRecord?) -> ChatMessageSummary {
        ChatMessageSummary(
            MobileAppMessageRecord(
                stored: MobileStoredChatMessageRecord(
                    reference: MobileStoredChatMessageRefRecord(sessionId: "7", handle: 1),
                    body: "one…three…five…", outbound: false, deliveryState: nil, isDeleted: false,
                    createdAtMs: 1_000, wireId: 4, epoch: nil, isEdited: false, presence: .present,
                    receivedLate: false, deliveredLate: false, originalBody: nil, senderAddress: nil,
                    senderHint: nil, senderHandle: nil, reception: nil, rowId: 1, deliveredFlooded: false,
                    reactions: [], isReply: false, isEditOfUnknown: false, isStatus: false,
                    isForwardSecret: false, replyTarget: nil, quote: nil, repeats: nil, parts: parts
                ),
                senderNodeHint: nil, quotedSenderNodeHint: nil, repeaters: [], reactions: [], reviseUntilMs: nil
            ),
            peers: []
        )
    }

    private static func parts(_ pieces: [MobileStoredChatPiece]) -> MobileStoredChatPartsRecord {
        MobileStoredChatPartsRecord(present: 0b10101, count: 6, finalized: true, pieces: pieces)
    }

    @Test func piecesArriveInOrderWithHowEachGapStands() {
        let message = Self.summary(parts: Self.parts([
            .text(text: "one"), .gap(gap: .coming),
            .text(text: "three"), .gap(gap: .missing),
            .text(text: "five"), .gap(gap: .unavailable),
        ]))
        #expect(message.pieces == [
            .text("one"), .gap(.coming), .text("three"), .gap(.missing), .text("five"), .gap(.unavailable),
        ])
        #expect(message.body == "one…three…five…")
    }

    @Test func aMessageWithNowhereToTearHasNoPieces() {
        #expect(Self.summary(parts: nil).pieces.isEmpty)
        #expect(Self.summary(parts: Self.parts([])).pieces.isEmpty)
    }

    /// The body reads the same in either state, so only the pieces can tell
    /// the transcript to draw the row again.
    @Test func aGapChangingStateChangesTheMessage() {
        let coming = Self.summary(parts: Self.parts([.text(text: "one"), .gap(gap: .coming)]))
        let missing = Self.summary(parts: Self.parts([.text(text: "one"), .gap(gap: .missing)]))
        #expect(coming != missing)
    }
}

@Suite @MainActor
struct GapLabelTests {
    private static func size(of gap: MessageGap, at textSize: DynamicTypeSize) -> CGSize {
        let label = GapLabel(gap: gap, onRequest: {}).dynamicTypeSize(textSize)
        return UIHostingController(rootView: label).sizeThatFits(in: CGSize(width: 200, height: 1_000))
    }

    @Test(arguments: [DynamicTypeSize.large, .accessibility5])
    func askingForAPartKeepsTheLabelsSize(textSize: DynamicTypeSize) {
        let label = Self.size(of: .missing, at: textSize)
        #expect(label.width > 0)
        #expect(Self.size(of: .coming, at: textSize) == label)
    }
}

@Suite
struct TornBubbleTests {
    private static let rect = CGRect(x: 10, y: 20, width: 206, height: 60)

    /// Every point an outline passes through, control points aside.
    private static func points(_ shape: BubbleShape, in rect: CGRect = rect) -> [CGPoint] {
        var points: [CGPoint] = []
        shape.path(in: rect).forEach { element in
            switch element {
            case let .move(to), let .line(to): points.append(to)
            case let .quadCurve(to, _): points.append(to)
            case let .curve(to, _, _): points.append(to)
            case .closeSubpath: break
            }
        }
        return points
    }

    /// The edge of `shape` within a tooth of `y`, left to right, as offsets
    /// from `y`.
    private static func edge(_ shape: BubbleShape, at y: CGFloat) -> [CGPoint] {
        points(shape)
            .filter { (0...BubbleShape.toothDepth).contains($0.y - y) }
            .map { CGPoint(x: $0.x.rounded(), y: $0.y - y) }
            .sorted { $0.x < $1.x }
    }

    @Test(arguments: [false, true])
    func teethMatchAcrossAGap(isOutbound: Bool) {
        let above = BubbleShape(isOutbound: isOutbound, showsTail: true, isBottomTorn: true)
        let below = BubbleShape(isOutbound: isOutbound, showsTail: true, isTopTorn: true)
        let lower = Self.edge(below, at: Self.rect.minY)
        #expect(Self.edge(above, at: Self.rect.maxY - BubbleShape.toothDepth) == lower)
        // 200 points of bubble, beside the tail's gutter: 13 teeth.
        #expect(lower.count == 27)
        #expect(lower.first?.x == (isOutbound ? 10 : 16))
        #expect(lower.last?.x == (isOutbound ? 210 : 216))
    }

    @Test(arguments: [8, 29, 52, 200, 263.5] as [CGFloat])
    func aTearHasWholeTeeth(width: CGFloat) throws {
        let tear = BubbleShape.tear(from: 3, to: 3 + width, at: 5)
        #expect(tear.count.isMultiple(of: 2) == false)
        let teeth = (tear.count - 1) / 2
        #expect(teeth == max(2, Int((width / BubbleShape.toothWidth).rounded())))
        #expect(tear.first == CGPoint(x: 3, y: 5))
        let last = try #require(tear.last)
        #expect(abs(last.x - (3 + width)) < 0.001 && last.y == 5)
        #expect(tear.map(\.y).max() == 5 + BubbleShape.toothDepth)
    }

    @Test func theTailGoesWithATornBottom() {
        func reach(torn: Bool) -> CGFloat? {
            Self.points(BubbleShape(isOutbound: true, showsTail: true, isBottomTorn: torn)).map(\.x).max()
        }
        #expect(reach(torn: false) == Self.rect.maxX)
        #expect(reach(torn: true) == Self.rect.maxX - BubbleShape.tailWidth)
    }

    @Test func aPieceTornOnTopKeepsItsTail() {
        let points = Self.points(BubbleShape(isOutbound: true, showsTail: true, isTopTorn: true))
        #expect(points.contains(CGPoint(x: Self.rect.maxX, y: Self.rect.maxY)))
    }
}
