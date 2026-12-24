import Combine
import SwiftUI
import UIKit
import UMSHMobileCore

/// When the conversation picked up again after a lull.
///
/// The day is set apart from the time because they answer different questions:
/// scrolling through history the reader is looking for the day, and having
/// found it, wants to know the hour.
struct TranscriptDateSeparator: View {
    let date: Date

    /// Toggled at midnight so "Today" does not survive into tomorrow. The
    /// label is computed at render, and nothing else re-renders a row whose
    /// message has not changed.
    @State private var dayRollover = false

    var body: some View {
        (Text(day).fontWeight(.semibold) + Text(" \(time)"))
            .font(.caption2)
            .foregroundStyle(.secondary)
            .frame(maxWidth: .infinity)
            .padding(.vertical, 12)
            .onReceive(
                NotificationCenter.default
                    .publisher(for: .NSCalendarDayChanged)
                    .receive(on: DispatchQueue.main)
            ) { _ in dayRollover.toggle() }
    }

    private var time: String {
        date.formatted(date: .omitted, time: .shortened)
    }

    private var day: String {
        let calendar = Calendar.current
        if calendar.isDateInToday(date) { return "Today" }
        if calendar.isDateInYesterday(date) { return "Yesterday" }
        // Inside the last week a weekday name places a message better than a
        // date does; past that it stops being a landmark and the date is what
        // is left to go on.
        if let weekAgo = calendar.date(byAdding: .day, value: -6, to: Date.now),
           date >= calendar.startOfDay(for: weekAgo) {
            return date.formatted(.dateTime.weekday(.wide))
        }
        return date.formatted(date: .abbreviated, time: .omitted)
    }
}

/// The Messages bubble: a rounded rectangle with a tail curling out of the
/// bottom corner on the sender's side.
///
/// Only the last bubble of a run carries the tail. That is what makes several
/// consecutive messages read as one person talking rather than as several
/// separate remarks.
struct BubbleShape: Shape {
    static let cornerRadius: CGFloat = 17
    /// How far the tail reaches past the body of the bubble. The bubble keeps
    /// this much clear on its tail side, tail or no tail, so that every bubble
    /// of a run lines up whether or not it is the one carrying it.
    static let tailWidth: CGFloat = 6
    /// How far up the side the tail leaves the bubble.
    private static let tailRise: CGFloat = 13
    /// How far the underside scoops back up into the bubble before rejoining
    /// the bottom edge. This is the whole difference between a tail and a
    /// wedge: without the scoop the corner just looks pulled out of shape.
    private static let scoopDepth: CGFloat = 4.5
    private static let scoopLength: CGFloat = 12
    /// How wide a tooth of a torn edge is, before rounding to a whole number
    /// of them.
    static let toothWidth: CGFloat = 15
    static let toothDepth: CGFloat = 7

    var isOutbound: Bool
    /// Ignored where the bottom is torn: the tail would hang from the part
    /// that is missing.
    var showsTail: Bool
    /// A missing part comes before what this bubble holds, or after it.
    var isTopTorn = false
    var isBottomTorn = false

    func path(in rect: CGRect) -> Path {
        let path = outboundPath(in: rect)
        guard !isOutbound else { return path }
        // Mirrored rather than traced a second time. One closed outline fills
        // the same whichever way round it is wound, so the reflection needs no
        // correction—which is exactly what an added-on tail would have.
        return path.applying(
            CGAffineTransform(a: -1, b: 0, c: 0, d: 1, tx: 2 * rect.midX, ty: 0)
        )
    }

    /// The points of a tear across a bubble, its teeth pointing down from `y`.
    /// Both edges of one tear are this same line, which is why they match.
    static func tear(from left: CGFloat, to right: CGFloat, at y: CGFloat) -> [CGPoint] {
        let teeth = max(2, Int(((right - left) / toothWidth).rounded()))
        let half = (right - left) / CGFloat(teeth * 2)
        return (0...teeth * 2).map { index in
            CGPoint(
                x: left + CGFloat(index) * half,
                y: index.isMultiple(of: 2) ? y : y + toothDepth
            )
        }
    }

    /// The bubble as a single continuous outline, tail at the bottom right.
    ///
    /// One path, not a rounded rectangle with a tail added to it: the scoop
    /// under the tail is a bite taken *out* of the bottom edge, and a separate
    /// tail unioned onto a full rectangle can only ever add to it—the
    /// rectangle's own bottom edge fills the bite straight back in, leaving a
    /// wedge.
    private func outboundPath(in rect: CGRect) -> Path {
        let body = CGRect(
            x: rect.minX,
            y: rect.minY,
            width: max(0, rect.width - Self.tailWidth),
            height: rect.height
        )
        let radius = min(Self.cornerRadius, min(body.width, body.height) / 2)
        guard radius > 0 else { return Path(body) }
        guard showsTail || isTopTorn || isBottomTorn else {
            return Path(roundedRect: body, cornerRadius: radius, style: .continuous)
        }

        let left = body.minX, right = body.maxX
        let top = body.minY, bottom = body.maxY
        let rise = min(Self.tailRise, body.height - radius)
        let scoop = min(Self.scoopLength, body.width - radius)

        var path = Path()
        if isTopTorn {
            path.addLines(Self.tear(from: left, to: right, at: top))
        } else {
            path.move(to: CGPoint(x: left + radius, y: top))
            path.addLine(to: CGPoint(x: right - radius, y: top))
            path.addQuadCurve(
                to: CGPoint(x: right, y: top + radius),
                control: CGPoint(x: right, y: top)
            )
        }
        if isBottomTorn {
            for point in Self.tear(from: left, to: right, at: bottom - Self.toothDepth).reversed() {
                path.addLine(to: point)
            }
        } else {
            if showsTail {
                // Down the side to where the tail begins.
                path.addLine(to: CGPoint(x: right, y: bottom - rise))
                // Out and down to the point, bulging as it goes.
                path.addCurve(
                    to: CGPoint(x: right + Self.tailWidth, y: bottom),
                    control1: CGPoint(x: right + Self.tailWidth * 0.7, y: bottom - rise * 0.55),
                    control2: CGPoint(x: right + Self.tailWidth, y: bottom - rise * 0.2)
                )
                // Back under it: up into the bubble, then down to the bottom
                // edge.
                path.addCurve(
                    to: CGPoint(x: right - scoop, y: bottom),
                    control1: CGPoint(x: right - 1, y: bottom - Self.scoopDepth),
                    control2: CGPoint(x: right - scoop * 0.55, y: bottom - Self.scoopDepth)
                )
            } else {
                path.addLine(to: CGPoint(x: right, y: bottom - radius))
                path.addQuadCurve(
                    to: CGPoint(x: right - radius, y: bottom),
                    control: CGPoint(x: right, y: bottom)
                )
            }
            path.addLine(to: CGPoint(x: left + radius, y: bottom))
            path.addQuadCurve(
                to: CGPoint(x: left, y: bottom - radius),
                control: CGPoint(x: left, y: bottom)
            )
        }
        if !isTopTorn {
            path.addLine(to: CGPoint(x: left, y: top + radius))
            path.addQuadCurve(
                to: CGPoint(x: left + radius, y: top),
                control: CGPoint(x: left, y: top)
            )
        }
        path.closeSubpath()
        return path
    }
}

/// A placeholder bubble for a known sequence gap, holding the missing
/// message's ordered position in an inbound-styled bubble: a spinner while a
/// repair is under way, and a button that asks for it when none is. One
/// bubble stands for a whole run of adjacent gaps in the same state.
struct GapPlaceholderBubble: View {
    let count: Int
    /// Reserve the avatar column a group's inbound bubbles keep, so the
    /// spinner lines up with the messages around it instead of sitting a
    /// gutter's width to their left.
    var reservesAvatarGutter = false
    /// Ask for the run, when no repair is under way for it.
    var onRequest: (() -> Void)?

    var body: some View {
        HStack(alignment: .bottom, spacing: ChatMessageBubble.gutterSpacing) {
            if reservesAvatarGutter {
                Color.clear.frame(width: ChatMessageBubble.avatarGutter, height: 1)
            }
            if let onRequest {
                Button(action: onRequest) {
                    Image(systemName: "arrow.down")
                        .font(.body.weight(.semibold))
                        .foregroundStyle(.tint)
                        .padding(.horizontal, 14)
                        .padding(.vertical, 10)
                        .background(
                            Color(uiColor: .systemGray5),
                            in: BubbleShape(isOutbound: false, showsTail: true)
                        )
                        .contentShape(BubbleShape(isOutbound: false, showsTail: true))
                }
                .buttonStyle(.plain)
                .accessibilityLabel(String(
                    localized: "Request \(count) missing messages",
                    comment: "Button standing in for messages that never arrived: asks their senders for them. Has plural variants."
                ))
                .accessibilityIdentifier("gap-request")
            } else {
                ProgressView()
                    .controlSize(.small)
                    .padding(.horizontal, 14)
                    .padding(.vertical, 10)
                    .background(
                        Color(uiColor: .systemGray5),
                        in: BubbleShape(isOutbound: false, showsTail: true)
                    )
                    .accessibilityLabel(String(
                        localized: "Waiting for \(count) missing messages",
                        comment: "Spinner standing in for messages that never arrived, while they are asked for. Has plural variants."
                    ))
            }
            Spacer(minLength: ChatMessageBubble.oppositeMargin)
        }
    }
}

struct ChatMessageBubble: View, @MainActor Equatable {
    /// The column a group's sender avatars sit in. Held open for every bubble
    /// of a run so they all start at the same place; shared with
    /// ``GapPlaceholderBubble`` so gap spinners line up too.
    static let avatarGutter: CGFloat = 28
    static let gutterSpacing: CGFloat = 6
    /// The narrowest the far margin may get, which is what stops a bubble from
    /// running the full width of the screen.
    static let oppositeMargin: CGFloat = 64

    let message: ChatMessageSummary
    /// How well the conversation this bubble belongs to is protected, which is
    /// what an outbound bubble is colored by—unless it went under a session
    /// with forward secrecy.
    let security: ConversationSecurity
    /// Where this message sits in its run, which decides the tail, the sender
    /// header, the avatar, and the space above it.
    var presentation = MessagePresentation()
    /// Settled states (Delivered, or Sent where nothing more is expected)
    /// only annotate the newest outbound message; older ones would repeat
    /// the same information on every row.
    var isMostRecentOutbound = false
    /// Whether the far end answers this message with an acknowledgment. A
    /// direct message is not done when it leaves the radio; a group
    /// message is, since nobody acks a multicast.
    var expectsAcknowledgment = false
    /// Who sent this, in a group conversation. Absent for a direct chat,
    /// where every inbound bubble has the same sender.
    var senderLabel: String?
    /// The name status text opens with. Set only for status text, which has
    /// no bubble.
    var statusName: String?
    /// The sender's hint, which is what their avatar is derived from.
    var senderHint: MeshNodeHint?
    /// The outline of the sender's avatar. A sender this phone knows nothing
    /// else about has at least sent a chat message, so it defaults to the
    /// chat circle.
    var senderShape: PeerAvatarShape = .circle
    var onEdit: (() -> Void)?
    var onDelete: (() -> Void)?
    /// Put a failed message back on the air. Present only while the message
    /// reads "Not Delivered" or "Unconfirmed"; both the red badge and the
    /// menu's Try Again invoke it.
    var onResend: (() -> Void)?
    /// Ask for the parts of a message that came in part, while they can be.
    var onRequestParts: (() -> Void)?
    var onShowDetails: (() -> Void)?
    var onShowSender: (() -> Void)?
    /// Toggle a palette glyph: the core adds it, or withdraws it when it is
    /// already ours. The menu marks the current choice, so the same tap
    /// that selects also unselects.
    var onReact: ((String) -> Void)?
    /// Open the emoji picker. Present with `onReact`.
    var onPickReaction: (() -> Void)?
    /// Emoji lately picked, newest first, offered beside the emoji picker.
    var recentReactions: [String] = []
    /// Start a reply to this message. Absent where there is nothing a reply
    /// could name.
    var onReply: (() -> Void)?
    /// Who sent the message this one replies to, as its quote names them.
    var quoteName: String?
    /// Show the message this one replies to.
    var onOpenQuote: (() -> Void)?

    @State private var showsOriginalBody = false

    /// The closures are not comparable, but they are derived from the message
    /// and only their presence changes what the menu offers; a bubble whose
    /// message, delivery annotation and place in its run are unchanged renders
    /// identically.
    ///
    /// `onShowDetails` and `onShowSender` are deliberately left out:
    /// `onShowDetails` is always provided, and `onShowSender`'s presence
    /// tracks `senderLabel`/`senderHint`, which are compared. If either ever
    /// becomes independently conditional, it must join this comparison.
    static func == (lhs: Self, rhs: Self) -> Bool {
        lhs.message == rhs.message
            && lhs.security == rhs.security
            && lhs.presentation == rhs.presentation
            && lhs.isMostRecentOutbound == rhs.isMostRecentOutbound
            && lhs.expectsAcknowledgment == rhs.expectsAcknowledgment
            && lhs.senderLabel == rhs.senderLabel
            && lhs.statusName == rhs.statusName
            && lhs.senderHint == rhs.senderHint
            && lhs.senderShape == rhs.senderShape
            && (lhs.onEdit == nil) == (rhs.onEdit == nil)
            && (lhs.onDelete == nil) == (rhs.onDelete == nil)
            && (lhs.onResend == nil) == (rhs.onResend == nil)
            && (lhs.onRequestParts == nil) == (rhs.onRequestParts == nil)
            && (lhs.onReact == nil) == (rhs.onReact == nil)
            && lhs.recentReactions == rhs.recentReactions
            && (lhs.onReply == nil) == (rhs.onReply == nil)
            && lhs.quoteName == rhs.quoteName
            && (lhs.onOpenQuote == nil) == (rhs.onOpenQuote == nil)
    }

    private var isFailed: Bool { message.isDeliveryFailed }

    /// Room kept clear beside a failed bubble for the failure badge: the
    /// glyph plus the gap that separates them. Scaled with the badge's own
    /// text style so the reserve tracks the glyph across Dynamic Type sizes.
    @ScaledMetric(relativeTo: .body) private var failureBadgeReserve: CGFloat = 26

    var body: some View {
        if message.isDeleted {
            // A tombstone, not a message: no bubble, no menu, no captions.
            Text(message.isOutbound ? "You deleted a message" : "Message deleted")
                .font(.caption)
                .italic()
                .foregroundStyle(.secondary)
                .frame(maxWidth: .infinity, alignment: message.isOutbound ? .trailing : .leading)
                .padding(.horizontal, 8)
        } else if message.isUnavailable {
            // A gap whose repair failed: a subtle loss marker in its slot.
            Text("Message unavailable")
                .font(.caption)
                .italic()
                .foregroundStyle(.secondary)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, 8)
        } else {
            HStack(alignment: .bottom, spacing: Self.gutterSpacing) {
                if message.isOutbound {
                    Spacer(minLength: Self.oppositeMargin)
                } else if senderLabel != nil {
                    gutter
                }
                VStack(alignment: message.isOutbound ? .trailing : .leading, spacing: 2) {
                    SenderLabelStack(spacing: 2) {
                        // Named once at the top of a run: the following lines
                        // are the same person still talking, and repeating
                        // them on every bubble is what makes a group chat
                        // unreadable.
                        if let senderLabel, presentation.isFirstInRun, statusName == nil {
                            senderLabelText(senderLabel)
                        }
                        reactionsAndBubble
                            // The whole group—bubble and chips—is what the
                            // context menu lifts. The preview mask must cover
                            // the chips too or they are sliced at the bubble
                            // outline the moment the menu opens; a full-rect
                            // mask works because the lift keeps transparent
                            // pixels transparent, so the gaps around the chips
                            // show the dimmed transcript—and the sender label
                            // the chips may share a row with—rather than a
                            // platter. (A custom preview view is NOT
                            // equivalent: those are backed by an opaque system
                            // platter.)
                            .contentShape(.contextMenuPreview, Rectangle())
                            .contextMenu {
                                menuItems
                            }
                            .alert("Original Message", isPresented: $showsOriginalBody) {
                                Button("OK", role: .cancel) {}
                            } message: {
                                Text(message.originalBody ?? "")
                            }
                            // The row's frame changes size when its first
                            // reaction arrives or its last one leaves—the
                            // reserved chip strips appear and disappear with
                            // them. The context-menu interaction UIKit hangs on
                            // this view caches the lift geometry it was born
                            // with, and reopening the menu after such a resize
                            // lifts a stale-sized snapshot: the bubble clipped
                            // to a rectangle, the chip drawn into it. Changing
                            // identity on exactly that toggle rebuilds the view
                            // and its interaction at the new size. So does a
                            // chip joining or leaving a bubble widened to clear
                            // its sender label, which can change its width, and
                            // a missing part that arrives or can no longer be
                            // asked for, whose label is narrower. A reaction
                            // merely replacing another keeps the size, the
                            // identity, and the open menu, and so does asking
                            // for a part.
                            .id(
                                LiftGeometry(
                                    isReacted: !message.reactions.isEmpty,
                                    labelClearance: labelClearance,
                                    pieceTexts: message.pieces.compactMap(\.text),
                                    lostGaps: message.pieces.count {
                                        $0 == .gap(.unavailable)
                                            || ($0 == .gap(.missing) && onRequestParts == nil)
                                    }
                                )
                            )
                            .layoutValue(
                                key: ReactionStrip.self,
                                value: message.reactions.isEmpty
                                    ? nil
                                    : ReactionStrip(
                                        reach: ReactionBadgeView.reach(for: message.reactions),
                                        height: reactionRoom
                                    )
                            )
                    }
                    // Redrawn once more when a direct message's repeats have
                    // gone quiet, to settle into waiting for its ack.
                    if caption(at: .now) != nil {
                        TimelineView(.explicit(captionSettlesAt.map { [$0] } ?? [])) { _ in
                            if let caption = caption(at: .now) {
                                Text(caption)
                                    .font(.caption2)
                                    .fontWeight(isFailed ? .semibold : .regular)
                                    .foregroundStyle(isFailed ? AnyShapeStyle(.red) : AnyShapeStyle(.secondary))
                                    .padding(.horizontal, 4)
                                    // Sent becoming Delivered crossfades the words
                                    // in place. Only the text: the caption's own
                                    // arrival and departure change the row's
                                    // height, and this row sits at the live edge
                                    // where the scroll is being held.
                                    .contentTransition(.opacity)
                                    .animation(UMSHAnimation.accessory, value: caption)
                            }
                        }
                    }
                }
                if !message.isOutbound { Spacer(minLength: Self.oppositeMargin) }
            }
        }
    }

    /// The avatar column beside a group's inbound bubbles. Every bubble in a
    /// run reserves it so they line up, and only the last one fills it—the
    /// avatar belongs beside the end of what that member said, as in Messages.
    @ViewBuilder
    private var gutter: some View {
        if presentation.isLastInRun, statusName == nil, let senderHint {
            Button {
                onShowSender?()
            } label: {
                // The same deterministic avatar this member gets everywhere
                // else: derived from the hint their frames carry, so it is
                // stable before anyone knows who they are.
                PeerAvatar(hint: senderHint, shape: senderShape, diameter: Self.avatarGutter)
            }
            .buttonStyle(.plain)
            .disabled(onShowSender == nil)
            .accessibilityLabel(senderLabel ?? "Sender")
        } else {
            Color.clear.frame(width: Self.avatarGutter, height: 1)
        }
    }

    private func senderLabelText(_ label: String) -> some View {
        Text(label)
            .font(.caption)
            .foregroundStyle(.secondary)
            .padding(.horizontal, 12)
    }

    /// How far the reaction cluster reaches past the bubble's outer edge into
    /// the sender label's row—what the bubble widens by, beyond the label, to
    /// keep the chips clear of the name. Absent unless this bubble carries both
    /// a label and reactions.
    private var labelClearance: CGFloat? {
        guard senderLabel != nil, statusName == nil, presentation.isFirstInRun,
              !message.reactions.isEmpty
        else {
            return nil
        }
        return max(0, ReactionBadgeView.reach(for: message.reactions) - ReactionBadgeView.outset)
    }

    private var shape: BubbleShape {
        BubbleShape(isOutbound: message.isOutbound, showsTail: presentation.isLastInRun)
    }

    /// The strip kept clear above the message for its chips. They lap over a
    /// bubble's corner, but status text has no corner to spare, nor has a
    /// message whose beginning is missing: they stand clear of its first line
    /// instead.
    private var reactionRoom: CGFloat {
        guard !message.reactions.isEmpty else { return 0 }
        var hasCorner = statusName == nil
        if case .gap = message.pieces.first { hasCorner = false }
        return ReactionBadgeView.overhang + (hasCorner ? 0 : 12)
    }

    /// The bubble with its reaction chips laid out over the top corner—the
    /// unit the transcript shows and the context menu lifts.
    ///
    /// The chips are laid out here rather than floated as an overlay: an
    /// overlay that spills past its row gets composited under the
    /// neighbouring bubbles, each of which is a real UITextView. Reserving
    /// the overhang keeps them whole.
    private var reactionsAndBubble: some View {
        // The reserved strips above and outside the bubble are what the
        // cluster lives in: the chips sit high, the corner chip overhangs the
        // bubble's outer edge, and the thought-dot trail falls wholly outside
        // it—all without anything ever poking past the group's own bounds,
        // where the neighbouring rows (and the lift snapshot) would clip it.
        //
        // Nothing beside the bubble is ever a layout sibling. The failure
        // badge and the reaction chips both hang in *reserved* padding and
        // draw as overlays: a sibling feeds SwiftUI's width negotiation with
        // the UITextView-backed bubble, and on short messages that
        // negotiation does not converge—the placement pass re-proposes the
        // row its ideal width minus the sibling again, and the bubble
        // collapses to a character-wide column. A constant inset subtracts
        // the same amount from every proposal, so there is nothing to
        // disagree about.
        bubble
            .padding(.trailing, isFailed ? failureBadgeReserve : 0)
            .overlay(alignment: .trailing) {
                if isFailed {
                    // The badge is the button: the thing saying the message
                    // failed is the thing that tries again. Plain style so
                    // the glyph stays exactly the badge it always was.
                    Button {
                        onResend?()
                    } label: {
                        Image(systemName: "exclamationmark.circle.fill")
                            .font(.body)
                            .foregroundStyle(.red)
                    }
                    .buttonStyle(.plain)
                    .disabled(onResend == nil)
                    .accessibilityLabel(
                        message.isUndelivered ? Text("Message not delivered") : Text("Message unconfirmed")
                    )
                    .accessibilityHint(onResend == nil ? "" : "Sends the message again")
                }
            }
            .padding(.top, reactionRoom)
            .padding(
                message.isOutbound ? .leading : .trailing,
                message.reactions.isEmpty ? 0 : ReactionBadgeView.outset
            )
            .overlay(alignment: message.isOutbound ? .topLeading : .topTrailing) {
                if !message.reactions.isEmpty {
                    ReactionBadgeView(
                        reactions: message.reactions,
                        isOutbound: message.isOutbound,
                        security: security
                    )
                    .padding(.top, ReactionBadgeView.topInset)
                    .padding(
                        message.isOutbound ? .leading : .trailing,
                        ReactionBadgeView.cornerInset
                    )
                }
            }
    }

    @ViewBuilder
    private var menuItems: some View {
        if let onReact {
            reactionPicker(onReact)
        }
        if let onReply {
            Button("Reply", systemImage: "arrowshape.turn.up.left", action: onReply)
        }
        if let onRequestParts {
            Button(
                String(
                    localized: "Ask for Missing Parts",
                    comment: "Menu item: ask a message's sender for the parts of it that never arrived."
                ),
                systemImage: "arrow.down.circle",
                action: onRequestParts
            )
        }
        Button("Copy", systemImage: "doc.on.doc") {
            UIPasteboard.general.string = message.body
        }
        if message.originalBody != nil {
            Button("View Original", systemImage: "clock.arrow.circlepath") {
                showsOriginalBody = true
            }
        }
        if let onResend {
            // The words match what confirming will do: a recent failure
            // retries in place, an old one goes out as a new message.
            Button(
                message.actions.resend == .inPlace ? "Try Again" : "Resend",
                systemImage: "arrow.clockwise",
                action: onResend
            )
        }
        if let onEdit {
            Button("Edit", systemImage: "pencil", action: onEdit)
        }
        if let onShowDetails {
            Button("Details", systemImage: "info.circle", action: onShowDetails)
        }
        if let onDelete {
            Button("Delete", systemImage: "trash", role: .destructive, action: onDelete)
        }
    }

    /// The reactions, in whichever form the platform's menus draw well: the
    /// six on one row, and under them ⊕ and the emoji lately picked.
    ///
    /// Toggles rather than a picker, which ignores a tap on what is already
    /// chosen: that tap is how a reaction is taken back.
    ///
    /// On a Mac the app's UIKit menus are bridged to real AppKit menus, whose
    /// items carry a title, an image and a state, and have no rows of glyphs.
    /// A vertical list of named commands is what a Mac menu looks like anyway.
    @ViewBuilder
    private func reactionPicker(_ onReact: @escaping (String) -> Void) -> some View {
        let mine = message.myReaction?.glyph
        let isOnMac = ProcessInfo.processInfo.isiOSAppOnMac
        // A palette centers a short row, so the second is kept as long as the
        // first and lines up under it. A Mac's list has no row to fill.
        let recent = ReactionEmoji.recentChoices(recentReactions, mine: mine, filled: !isOnMac)
        if isOnMac {
            Section {
                ForEach(ReactionEmoji.palette, id: \.glyph) { entry in
                    // The glyph rides in the title, which crosses the bridge
                    // whole, and the name beside it is what makes a menu row
                    // readable at a glance.
                    reactionToggle(entry.glyph, mine: mine, onReact) {
                        Text("\(entry.glyph)  \(ReactionEmoji.name(for: entry.glyph).capitalized)")
                    }
                }
                ForEach(recent, id: \.self) { glyph in
                    reactionToggle(glyph, mine: mine, onReact) { Text(glyph) }
                }
                moreReactions
            }
        } else {
            ControlGroup {
                ForEach(ReactionEmoji.palette, id: \.glyph) { entry in
                    reactionToggle(entry.glyph, mine: mine, onReact) {
                        Text(entry.glyph)
                            .accessibilityLabel(ReactionEmoji.name(for: entry.glyph))
                    }
                }
            }
            .controlGroupStyle(.palette)
            ControlGroup {
                moreReactions
                ForEach(recent, id: \.self) { glyph in
                    reactionToggle(glyph, mine: mine, onReact) { Text(glyph) }
                }
            }
            .controlGroupStyle(.palette)
        }
    }

    /// Choosing a reaction either way is the same request: add it, or drop
    /// it if it was already ours.
    private func reactionToggle(
        _ glyph: String,
        mine: String?,
        _ onReact: @escaping (String) -> Void,
        @ViewBuilder label: () -> some View
    ) -> some View {
        Toggle(isOn: Binding(get: { mine == glyph }, set: { _ in onReact(glyph) }), label: label)
            // A palette's toggles otherwise leave the menu open.
            .menuActionDismissBehavior(.enabled)
    }

    @ViewBuilder
    private var moreReactions: some View {
        if let onPickReaction {
            Button(action: onPickReaction) {
                Label {
                    Text(
                        "More Reactions",
                        comment: "Menu item: pick any emoji to react to a message with."
                    )
                } icon: {
                    Image(systemName: "plus.circle")
                }
            }
        }
    }

    /// The tail eats into the bubble's own side, so its width is kept clear
    /// on whichever side it hangs off.
    private var tailEdge: Edge.Set {
        message.isOutbound ? .trailing : .leading
    }

    private func messageText(_ text: String) -> some View {
        SelectableMessageText(
            text: text,
            textColor: message.isOutbound ? .white : .label
        )
            .padding(.horizontal, 12)
            .padding(.vertical, 8)
            .padding(tailEdge, BubbleShape.tailWidth)
    }

    /// What the row shows of the message: its bubble, or status text in the
    /// bubble's place.
    @ViewBuilder
    private var bubble: some View {
        if let statusName {
            if message.pieces.isEmpty {
                statusText(message.body, name: statusName)
            } else {
                tornStatusText(name: statusName)
            }
        } else if message.pieces.isEmpty {
            filledBubble
        } else {
            tornBubble
        }
    }

    private func statusText(_ text: String, name: String?) -> some View {
        SelectableMessageText(
            text: text,
            textColor: .secondaryLabel,
            statusName: name,
            textAlignment: message.isOutbound ? .right : .left
        )
        .padding(.vertical, 2)
        .padding(tailEdge, BubbleShape.tailWidth)
    }

    private var filledBubble: some View {
        ZStack(alignment: .leading) {
            if let reply = message.reply {
                ReplyStack {
                    quote(reply)
                    messageText(message.body)
                }
            } else {
                messageText(message.body)
            }
            labelClearanceFloor
        }
            .background(fill, in: shape)
    }

    private var fill: Color {
        message.isOutbound
            ? (message.isForwardSecret ? ConversationSecurity.forwardSecret : security).tint
            : Color(uiColor: .systemGray5)
    }

    private func quote(_ reply: MessageQuote) -> some View {
        ReplyQuoteView(
            quote: reply,
            name: quoteName,
            isOutbound: message.isOutbound,
            security: security,
            onOpen: onOpenQuote
        )
        .padding([.horizontal, .top], 4)
        .padding(tailEdge, BubbleShape.tailWidth)
    }

    /// A short bubble under a long name is widened until its reaction chips
    /// clear the name, so the two can share a row. An invisible copy of the
    /// label sets the floor: it is the label's own width however the text is
    /// sized, and as a layer over the body it is offered the same width, so it
    /// takes nothing away from the body's width negotiation. It gives way by
    /// wrapping where the row is too narrow, and the label stack then keeps
    /// the chips' row apart.
    @ViewBuilder
    private var labelClearanceFloor: some View {
        if let senderLabel, let labelClearance {
            senderLabelText(senderLabel)
                .padding(.trailing, labelClearance)
                .fixedSize(horizontal: false, vertical: true)
                .frame(height: 0)
                .hidden()
                .accessibilityHidden(true)
        }
    }

    /// The bubble of a message that came in part, torn at each gap.
    private var tornBubble: some View {
        TornStack {
            labelClearanceFloor
            ForEach(Array(message.pieces.enumerated()), id: \.offset) { index, piece in
                switch piece {
                case let .text(text):
                    let isTopTorn = index > 0
                    let isBottomTorn = index < message.pieces.count - 1
                    // What this piece opens with keeps clear of the teeth.
                    let clearance = isTopTorn ? BubbleShape.toothDepth : 0
                    // Text and gaps alternate, so this is the first text.
                    let reply = index <= 1 ? message.reply : nil
                    BubbleShape(
                        isOutbound: message.isOutbound,
                        showsTail: presentation.isLastInRun,
                        isTopTorn: isTopTorn,
                        isBottomTorn: isBottomTorn
                    )
                    .fill(fill)
                    .layoutValue(key: TornStackRow.self, value: .fill)
                    if let reply {
                        quote(reply)
                            .padding(.top, clearance)
                            .layoutValue(key: TornStackRow.self, value: .stretched)
                    }
                    messageText(text)
                        .padding(.top, reply == nil ? clearance : 0)
                        .padding(.bottom, isBottomTorn ? BubbleShape.toothDepth : 0)
                case let .gap(gap):
                    gapLabel(gap)
                }
            }
        }
        // The menu is the whole message's, the gaps between its pieces too.
        .contentShape(Rectangle())
    }

    /// Status text that came in part, with a line for the tear.
    private func tornStatusText(name: String) -> some View {
        TornStack {
            if case .gap = message.pieces.first {
                statusText("", name: name)
            }
            ForEach(Array(message.pieces.enumerated()), id: \.offset) { index, piece in
                switch piece {
                case let .text(text):
                    statusText(text, name: index == 0 ? name : nil)
                case let .gap(gap):
                    TearLine()
                        .fill(Color(uiColor: .systemGray))
                        .frame(height: TearLine.height)
                        .padding(tailEdge, BubbleShape.tailWidth)
                        .accessibilityHidden(true)
                        .layoutValue(key: TornStackRow.self, value: .stretched)
                    gapLabel(gap)
                }
            }
        }
        .contentShape(Rectangle())
    }

    private func gapLabel(_ gap: MessageGap) -> some View {
        GapLabel(gap: gap, onRequest: onRequestParts)
            .padding(.horizontal, 12)
            .padding(tailEdge, BubbleShape.tailWidth)
            .layoutValue(key: TornStackRow.self, value: .gap)
    }

    private func caption(at now: Date) -> String? {
        var parts: [String] = []
        if message.isEdited { parts.append("Edited") }
        if message.isEditOfUnknown {
            parts.append(String(
                localized: "Received as an edit for an unknown previous message",
                comment: "Under a message that arrived as an edit of a message this phone never received, shown as a message of its own."
            ))
        } else if message.isReceivedLate {
            parts.append("Received late")
        }
        if message.isOutbound, let label = deliveryLabel(at: now) { parts.append(label) }
        return parts.isEmpty ? nil : parts.joined(separator: " · ")
    }

    /// When a direct message still waiting on its ack stops naming its
    /// repeaters, or `nil` when its caption is not waiting to change on its
    /// own.
    private var captionSettlesAt: Date? {
        guard message.isOutbound, expectsAcknowledgment,
              message.deliveryState == .sent,
              let progressAt = message.repeats?.progressAt
        else { return nil }
        return progressAt.addingTimeInterval(RepeatCaption.settle)
    }

    private func deliveryLabel(at now: Date) -> String? {
        guard let state = message.deliveryState else { return nil }
        switch state {
        case .undelivered:
            return String(
                localized: "Not Delivered",
                comment: "Delivery caption: our message never went out where its recipient could read it."
            )
        case .failed:
            return String(
                localized: "Unconfirmed",
                comment: "Delivery caption: our message went out, but no acknowledgment came back."
            )
        case .acknowledged:
            // A recovery from failure is noteworthy on its own row, unlike a
            // routine "Delivered" which only annotates the newest message.
            if message.isDeliveredLate { return "Delivered Late" }
            // The route missed and the flood found the way: worth seeing on
            // every row it happened to, since it says the path is failing.
            if message.isDeliveredFlooded { return "Delivered · Flooded" }
            return isMostRecentOutbound ? "Delivered" : nil
        case .sent:
            let repeats = RepeatCaption.text(
                lead: message.repeats?.lead,
                count: message.repeats?.count ?? 0
            )
            // Still waiting on the ack: not settled, so every row says so,
            // just as one says "Sending…"—first who carried it, then, once
            // that has gone quiet, the wait. Only where no ack is coming is
            // "Sent" the last word, and then it is as quiet as Delivered.
            if expectsAcknowledgment {
                guard let settlesAt = captionSettlesAt, now < settlesAt else {
                    return "Confirming Delivery…"
                }
                return repeats
            }
            return isMostRecentOutbound ? repeats : nil
        case .pending: return "Sending…"
        }
    }
}

/// How an outbound caption names the repeaters overheard carrying its
/// message.
enum RepeatCaption {
    /// How long after its delivery last moved a direct message goes on
    /// naming its repeaters before it settles into waiting for its ack.
    static let settle: TimeInterval = 2

    static func text(lead: String?, count: Int) -> String {
        guard count > 0 else { return "Sent" }
        // Repeats that named no repeater may be one repeater's several, so
        // they are counted as repeats, not repeaters.
        guard let lead else {
            return count == 1 ? "Heard a repeat" : "Heard \(count) repeats"
        }
        switch count - 1 {
        case 0: return "Sent via \(lead)"
        case 1: return "Sent via \(lead) and 1 other"
        case let others: return "Sent via \(lead) and \(others) others"
        }
    }
}

/// What a bubble's context-menu lift geometry depends on; see the note on
/// `.id` in ``ChatMessageBubble``.
private struct LiftGeometry: Hashable {
    var isReacted: Bool
    var labelClearance: CGFloat?
    var pieceTexts: [String]
    /// How many missing parts can no longer be had.
    var lostGaps: Int
}

/// The strip a bubble's group reserves for its reactions; absent when the
/// message has none.
private struct ReactionStrip: LayoutValueKey {
    static let defaultValue: ReactionStrip? = nil

    /// How far the cluster reaches in from the outer edge of the group.
    var reach: CGFloat
    var height: CGFloat
}

/// A sender label stacked over its bubble, sharing its row with the bubble's
/// reaction chips when they fit beside it.
///
/// The label is on the leading side and an inbound cluster hangs over the
/// trailing corner, so where the two clear each other the label sits in the
/// group's reserved chip strip, just as close to the bubble as ever. A short
/// bubble widens until they do; only where the row is too narrow for that
/// does the strip keep its own row. The group overlaps the label rather than taking it in: the label
/// stays out of the context-menu lift, and the lift's full-rect mask still
/// spans the whole strip, so the chips are never sliced.
///
/// A layout rather than a measured offset so the choice is made in the same
/// pass that sizes the bubble: nothing redraws, and the row's height never
/// changes under a held scroll position. Every child is proposed exactly what
/// a `VStack` would propose, which keeps the bubble's width negotiation as it
/// was.
private struct SenderLabelStack: Layout {
    var spacing: CGFloat

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        arrange(proposal, subviews).size
    }

    func placeSubviews(
        in bounds: CGRect,
        proposal: ProposedViewSize,
        subviews: Subviews,
        cache: inout ()
    ) {
        let child = ProposedViewSize(width: proposal.width, height: nil)
        for (subview, origin) in zip(subviews, arrange(proposal, subviews).origins) {
            subview.place(
                at: CGPoint(x: bounds.minX + origin.x, y: bounds.minY + origin.y),
                proposal: child
            )
        }
    }

    private func arrange(
        _ proposal: ProposedViewSize,
        _ subviews: Subviews
    ) -> (size: CGSize, origins: [CGPoint]) {
        let child = ProposedViewSize(width: proposal.width, height: nil)
        let sizes = subviews.map { $0.sizeThatFits(child) }
        // The label's own trailing padding is the gap it keeps from the
        // cluster. A bubble widened to clear its label lands exactly on the
        // boundary, so the comparison allows for the rounding of two
        // separately measured copies of the same text.
        if sizes.count == 2,
           let strip = subviews[1][ReactionStrip.self],
           sizes[0].width <= sizes[1].width - strip.reach + 1 {
            let label = sizes[0], group = sizes[1]
            // The label keeps the same distance from the bubble it has on an
            // unreacted message, at the foot of the chip strip. The strip
            // reaches above it; a label taller than the strip pushes the
            // group down instead.
            let groupY = max(0, label.height + spacing - strip.height)
            let labelY = groupY + strip.height - spacing - label.height
            return (
                CGSize(width: max(label.width, group.width), height: groupY + group.height),
                [CGPoint(x: 0, y: labelY), CGPoint(x: 0, y: groupY)]
            )
        }
        var origins: [CGPoint] = []
        var size = CGSize.zero
        for subviewSize in sizes {
            let y = origins.isEmpty ? 0 : size.height + spacing
            origins.append(CGPoint(x: 0, y: y))
            size.width = max(size.width, subviewSize.width)
            size.height = y + subviewSize.height
        }
        return (size, origins)
    }
}

/// UITextView-backed message body: pointer-driven selection (mouse or
/// trackpad drag, double-click for a word) works like any ordinary text,
/// which SwiftUI's `.textSelection(.enabled)` does not provide inside a
/// scroll view. Long presses are left to the bubble's context menu, as in
/// Messages; touch users select through the menu or a double tap.
private struct SelectableMessageText: UIViewRepresentable {
    let text: String
    /// Set explicitly because an outbound bubble is filled with a solid
    /// color: the body text and any link the detector finds both have to stay
    /// legible against it, and a link left to its own devices would not be.
    let textColor: UIColor
    /// The bold name status text opens with.
    var statusName: String?
    var textAlignment: NSTextAlignment = .natural

    func makeUIView(context: Context) -> BubbleTextView {
        let view = BubbleTextView()
        view.isEditable = false
        view.isSelectable = true
        view.isScrollEnabled = false
        view.backgroundColor = .clear
        view.textContainerInset = .zero
        view.textContainer.lineFragmentPadding = 0
        view.font = .preferredFont(forTextStyle: .body)
        view.adjustsFontForContentSizeCategory = true
        view.dataDetectorTypes = .link
        apply(textColor, to: view)
        return view
    }

    func updateUIView(_ view: BubbleTextView, context: Context) {
        let body = Self.attributed(
            text,
            statusName: statusName,
            alignment: textAlignment,
            color: textColor
        )
        if view.attributedText != body {
            view.attributedText = body
        }
        if view.textColor != textColor {
            apply(textColor, to: view)
        }
    }

    /// The message body with `umsh:` URIs marked up as links.
    ///
    /// Only ours. `dataDetectorTypes` stays on and keeps everything else, and
    /// keeps doing it better than a pattern here could: it knows the schemes
    /// this device can actually act on, so `tel:` links where there is a phone
    /// and an unknown `scheme://` links only where an app has claimed it—
    /// never offering a link that would go nowhere.
    ///
    /// What it will not claim is an opaque path under a scheme it does not
    /// know, and `umsh:gs:EMERGENCY` is exactly that: no `//`, no authority,
    /// nothing generic to recognize. Marking it here costs the detector
    /// nothing, since it passes over ranges that already carry a link.
    private static func attributed(
        _ body: String,
        statusName: String?,
        alignment: NSTextAlignment,
        color: UIColor
    ) -> NSAttributedString {
        let text = statusName.map { statusLine(name: $0, body: body) } ?? body
        let paragraph = NSMutableParagraphStyle()
        paragraph.alignment = alignment
        let font = UIFont.preferredFont(forTextStyle: .body)
        let body = NSMutableAttributedString(
            string: text,
            attributes: [.font: font, .foregroundColor: color, .paragraphStyle: paragraph]
        )
        if let statusName,
           let name = text.range(of: statusName),
           let bold = font.fontDescriptor.withSymbolicTraits(.traitBold) {
            body.addAttribute(
                .font,
                value: UIFont(descriptor: bold, size: 0),
                range: NSRange(name, in: text)
            )
        }
        guard let umshURI else { return body }
        for match in umshURI.matches(in: text, range: NSRange(text.startIndex..., in: text)) {
            guard let range = Range(match.range, in: text),
                  let url = URL(string: String(text[range]))
            else { continue }
            body.addAttribute(.link, value: url, range: match.range)
        }
        return body
    }

    /// The three forms `umsh-uri` emits, with a payload that may be
    /// percent-encoded and—for a group key—carry a query.
    ///
    /// The last character is matched apart from the rest so a URI ending a
    /// sentence does not swallow the full stop, or the comma in a list, or the
    /// bracket around an aside.
    private static let umshURI = try? NSRegularExpression(
        pattern: #"umsh:(?:n|gs|gk|cs|ck):[A-Za-z0-9\-._~%!$&'()*+,;=:@/?]*[A-Za-z0-9\-_~%$&*+=@/]"#,
        options: [.caseInsensitive]
    )

    private func apply(_ color: UIColor, to view: BubbleTextView) {
        view.textColor = color
        view.linkTextAttributes = [
            .foregroundColor: color,
            .underlineStyle: NSUnderlineStyle.single.rawValue
        ]
    }

    func sizeThatFits(
        _ proposal: ProposedViewSize,
        uiView: BubbleTextView,
        context: Context
    ) -> CGSize? {
        var width = proposal.width ?? .greatestFiniteMagnitude
        guard width > 0 else { return nil }
        if width.isFinite {
            // Propose whole points. Fractional widths make UITextView's
            // wrapping non-reproducible across layout passes, and any
            // non-convergent answer here can wedge SwiftUI in a layout loop.
            width = width.rounded(.down)
        }
        let measured = uiView.sizeThatFits(
            CGSize(width: width, height: .greatestFiniteMagnitude)
        )
        return CGSize(
            width: min(measured.width.rounded(.up), width),
            height: measured.height.rounded(.up)
        )
    }
}

final class BubbleTextView: UITextView {
    override func gestureRecognizerShouldBegin(
        _ gestureRecognizer: UIGestureRecognizer
    ) -> Bool {
        // Long press must fall through to the SwiftUI context menu on the
        // bubble; only pointer and double-tap selection stay on the text.
        if gestureRecognizer is UILongPressGestureRecognizer { return false }
        return super.gestureRecognizerShouldBegin(gestureRecognizer)
    }
}
