import SwiftUI
import UIKit
import UMSHMobileCore

/// One open transcript, whichever kind of conversation it belongs to.
///
/// Direct chats and group chats differ in who is on the other end,
/// not in how a transcript behaves—scrolling, composing, editing, and
/// delivery all work the same—so they share this view and the group case
/// adds only what a group needs: a sender over each inbound bubble, and a way
/// to ask an unidentified member who they are.
struct ConversationThreadView: View {
    private static let bottomAnchorID = "chat-transcript-bottom"

    // The hysteresis around follow mode; see `TranscriptScrollState`.
    private static let stopFollowingDistance: CGFloat = 360
    private static let resumeFollowingDistance: CGFloat = 240
    /// How far past the top the reader has to pull before the next page of
    /// history loads—far enough that it reads as asking for more, rather than
    /// as the bounce at the end of an ordinary flick.
    private static let edgePagingOverscroll: CGFloat = 48
    /// Approaching the bottom of a window that is not at the live edge loads
    /// forward, so reading back down to the present is continuous.
    private static let edgePagingDistanceFromBottom: CGFloat = 240
    /// How close to the top of the window the reader has to be for trimming
    /// its far end to be worth the correction it costs.
    private static let trimProximityToTop: CGFloat = 200
    private static let olderEdgeID = "chat-transcript-older-edge"
    private static let newerEdgeID = "chat-transcript-newer-edge"

    /// Which member's sheet is open, named by the one thing about them that
    /// cannot change. Everything else—their address, their name, whether
    /// they are a peer at all—is answered from the transcript at render, so
    /// the sheet is never older than what the transcript knows.
    private struct InspectedMember: Identifiable, Equatable {
        let hint: Data
        let nodeHint: MeshNodeHint?
        var id: Data { hint }
    }

    @Environment(\.ownChatName) private var ownChatName
    @Environment(\.forwardSecretConversations) private var forwardSecretConversations
    @Binding var conversation: ConversationListItem
    let radioSnapshot: RadioSnapshot
    let messageActions: ChatMessageActions
    let peerActions: PeerActions
    let groupActions: GroupConversationActions
    /// Group management, for the group sheet the group conversation's
    /// info sheet leads to.
    let groupManagementActions: GroupActions
    /// The full conversation list, handed to the peer profile sheet so its
    /// own "Message" push lands on a real transcript instead of a blank
    /// destination.
    @Binding var conversations: [DirectConversationSummary]
    /// Every saved peer, for naming group members: a member can be a peer
    /// this phone knows without a direct chat ever having been opened.
    let peers: [PeerSummary]
    /// What is waiting in the conversations this one is covering, counted by
    /// whoever opened it—the pill on the back button, as in Messages.
    let unreadElsewhere: Int
    /// Where the transcript is shown, which decides its chrome.
    let placement: ConversationThreadPlacement
    /// Ask to delete this conversation, with the list's confirmation. Nil
    /// where nothing would be left to show once it is gone.
    let requestDelete: (@MainActor () -> Void)?
    /// Put the transcript away beside the list, where there is nothing to
    /// pop back from.
    let leave: (@MainActor () -> Void)?
    /// Whether the peer or group is open beside the transcript, held by
    /// whoever shows it so the inspector stays open from one conversation
    /// to the next, as Mail's does. Nil keeps it here.
    let infoPresented: Binding<Bool>?

    @State private var draft: String
    /// The draft was written under forward secrecy, so it goes under it
    /// whatever is held when it is sent, until it is erased: what was
    /// written in violet never turns plain just before it is sent.
    @State private var secretDraft = false
    @State private var showsInfoHere = false
    /// A command that did not happen, and why.
    @State private var failure: FailureNotice?
    /// A send is under way, so another tap of Send is not a second message.
    @State private var isSending = false
    @State private var draftError: AppOperationError?
    @State private var editingMessage: ChatMessageSummary?
    /// The held route, while the offer to replace it is on screen.
    @State private var learnedPathOffer: LearnedPathOffer?
    @State private var editDraft = ""
    @State private var deletingMessage: ChatMessageSummary?
    /// The message an emoji is being picked for.
    @State private var reactingMessage: ChatMessageSummary?
    @AppStorage(ReactionEmoji.recentKey) private var recentReactions = ""
    @State private var resendingMessage: ChatMessageSummary?
    /// The warning before transmitting on `EMERGENCY` is open.
    @State private var showsEmergencyWarning = false
    /// The user agreed to that warning here, and the core took it. Covers
    /// the moment before the conversation is read again saying so.
    @State private var agreedHere = false
    /// What waits on that warning, when it is not the draft.
    @State private var certifiedAction: (() -> Void)?
    /// Why the core did not take the agreement, said once the warning has
    /// gone.
    @State private var certificationFailure: FailureNotice?
    /// What waits on that warning once the member sheet, which asked for
    /// it, has gone.
    @State private var certifyAfterMemberSheet: (() -> Void)?
    @State private var inspectedMember: InspectedMember?
    @State private var inspectedMessage: ChatMessageSummary?
    /// The message the draft replies to. Held here, like the communicator's
    /// conversation screen: leaving drops the reply and keeps the text.
    @State private var replyTarget: ChatMessageSummary?
    /// Bumped to put the cursor in the composer.
    @State private var composerFocusRequest = 0
    /// The row just shown from a quote, flashed so the eye finds it.
    @State private var highlightedMessageID: String?
    /// A row already in the window to bring into view, animated.
    @State private var revealRequest = TranscriptRestoreAnchor()
    @Environment(\.visibleConversationReporter) private var visibleConversationReporter
    @Environment(\.draftAdditions) private var draftAdditions
    /// The newest draft addition this composer has taken in, or was opened
    /// after: the draft it started from already held those.
    @State private var draftAdditionsSeen: Int?
    @Environment(\.transcriptLoader) private var transcriptLoader
    @Environment(\.showOnMap) private var showOnMap
    @Environment(\.dismiss) private var dismiss
    @Environment(\.dismissWindow) private var dismissWindow
    @Environment(\.scenePhase) private var scenePhase
    /// Between appearing and disappearing. Another screen pushed over this
    /// one leaves it alive, but not being read.
    @State private var isOnScreen = false
    /// Whether this transcript is counted as being read, so the service holds
    /// its banners back. Kept apart from `isOnScreen` so that every count
    /// taken is given back exactly once.
    @State private var isReportedVisible = false
    @State private var transcript = TranscriptWindow()
    /// Where the reader is, held by reference so that following a scroll costs
    /// nothing to draw. Every one of these changes many times per drag, and as
    /// view state each write would invalidate the transcript and re-diff every
    /// row in the window on every frame—none of them is something the
    /// transcript renders.
    @State private var scroll = TranscriptScrollState()
    /// Bumped by every change that should carry the reader to the live edge,
    /// and by nothing else. Follow is decided where the window is mutated
    /// rather than inferred from the result: a page of history arriving at the
    /// top and a message arriving at the bottom are indistinguishable as diffs,
    /// and only one of them means "scroll".
    @State private var scrollToBottomRequest = 0
    @State private var scrollToBottomScheduled = false
    /// Which row to put back under the reader after a page lands above them,
    /// and a counter so two restores to the same row still both fire.
    @State private var restoreAnchor = TranscriptRestoreAnchor()
    /// Programmatic offset control, used only to hold the viewport still while
    /// the window is edited around it. Never configured to track anything: the
    /// offset fields of a `ScrollPosition` are written by programmatic scrolls
    /// only, so this costs a state write per correction, not per scroll frame.
    @State private var scrollPosition = ScrollPosition()

    init(
        conversation: Binding<ConversationListItem>,
        radioSnapshot: RadioSnapshot,
        messageActions: ChatMessageActions = .unavailable,
        peerActions: PeerActions = .unavailable,
        groupActions: GroupConversationActions = .unavailable,
        groupManagementActions: GroupActions = .unavailable,
        conversations: Binding<[DirectConversationSummary]> = .constant([]),
        peers: [PeerSummary] = [],
        unreadElsewhere: Int = 0,
        placement: ConversationThreadPlacement = .pushed,
        requestDelete: (@MainActor () -> Void)? = nil,
        leave: (@MainActor () -> Void)? = nil,
        infoPresented: Binding<Bool>? = nil
    ) {
        _conversation = conversation
        self.radioSnapshot = radioSnapshot
        self.messageActions = messageActions
        self.peerActions = peerActions
        self.groupActions = groupActions
        self.groupManagementActions = groupManagementActions
        _conversations = conversations
        self.peers = peers
        self.unreadElsewhere = unreadElsewhere
        self.placement = placement
        self.requestDelete = requestDelete
        self.leave = leave
        self.infoPresented = infoPresented
        _draft = State(initialValue: conversation.wrappedValue.draftText)
    }

    /// The peer on the other end, for a direct conversation. A group has
    /// members rather than a counterpart, so this is nil there and every
    /// peer-specific affordance keys off it.
    private var peer: PeerSummary? {
        if case let .direct(direct) = conversation { return direct.peer }
        return nil
    }

    private func checkLearnedPathOffer() async {
        guard learnedPathOffer == nil, let peer, let offer = peerActions.learnedPathOffer,
              let route = await offer(peer)
        else { return }
        learnedPathOffer = LearnedPathOffer(peer: peer, route: route)
    }

    private var groupConversation: GroupConversationSummary? {
        if case let .group(group) = conversation { return group }
        return nil
    }

    /// The messages, or what stands in for them.
    private var transcriptContent: some View {
        VStack(spacing: 0) {
            // Gated on the summary rather than the window: the summary knows
            // synchronously whether anything was ever said here, so a long
            // transcript does not flash "No messages yet" before its first
            // page lands.
            if conversation.lastMessage == nil {
                ContentUnavailableView {
                    Label("No messages yet", systemImage: "bubble.left")
                } description: {
                    Text(emptyStateDescription)
                }
                .frame(maxHeight: .infinity)
            } else if !transcript.hasLoadedOnce {
                // Hold the scroll view back until its first page exists.
                // `defaultScrollAnchor(.bottom)` positions content the scroll
                // view already has; given an empty stack that fills in a moment
                // later, it has nothing to anchor and the transcript opens at
                // the top of the window instead of at the newest message.
                ProgressView()
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollViewReader { proxy in
                    ScrollView {
                        // A plain VStack, deliberately: LazyVStack re-measures
                        // rows as they enter the viewport, and combined with
                        // an animated scrollTo to a bottom anchor plus the
                        // geometry observer below, oscillating row heights
                        // can wedge the main thread in a layout loop (screen
                        // renders but touches never deliver). What keeps that
                        // affordable is the window: only a bounded slice of a
                        // conversation is ever built.
                        // Spacing comes from each row instead of the stack: a
                        // run of messages from one sender closes up, and the
                        // gap between runs stays open. Both are decided where
                        // the rows are derived, so neither is measured here on
                        // every frame of a scroll.
                        VStack(spacing: 0) {
                            // Fixed height, and always present when there is
                            // history behind the window: a row that changes
                            // size at the top edge while a page is landing
                            // fights the scroll restore below.
                            if transcript.hasOlder {
                                TranscriptEdgeSpinner(isLoading: transcript.isLoadingOlder)
                                    .id(Self.olderEdgeID)
                            }
                            let lastOutboundID = transcript.lastOutboundID
                            ForEach(transcript.rows) { item in
                                switch item {
                                case let .message(message, presentation):
                                    ChatMessageBubble(
                                        message: message,
                                        security: conversation.security,
                                        presentation: presentation,
                                        isMostRecentOutbound: message.id == lastOutboundID,
                                        expectsAcknowledgment: !isGroup,
                                        // Only a group message needs to say
                                        // who sent it; a direct one has one
                                        // possible sender.
                                        senderLabel: isGroup && !message.isOutbound
                                            ? memberName(for: message)
                                            : nil,
                                        statusName: statusName(for: message),
                                        senderHint: isGroup && !message.isOutbound
                                            ? message.senderNodeHint
                                            : nil,
                                        senderShape: message.senderAddress
                                            .flatMap(knownPeer(address:))?.avatarShape ?? .circle,
                                        // What a row offers is the core's
                                        // word, read with the row.
                                        onEdit: message.actions.edit
                                            ? {
                                                afterEmergencyCertified {
                                                    editDraft = message.body
                                                    editingMessage = message
                                                }
                                            }
                                            : nil,
                                        onDelete: message.actions.delete
                                            ? { afterEmergencyCertified { deletingMessage = message } }
                                            : nil,
                                        onResend: message.actions.resend != nil
                                            ? { afterEmergencyCertified { resendingMessage = message } }
                                            : nil,
                                        onRequestParts: message.actions.requestParts
                                            ? { afterEmergencyCertified { requestParts(message) } }
                                            : nil,
                                        onShowDetails: { inspectedMessage = message },
                                        onShowSender: isGroup && !message.isOutbound
                                            ? {
                                                inspectedMember = message.senderHint.map {
                                                    InspectedMember(hint: $0, nodeHint: message.senderNodeHint)
                                                }
                                            }
                                            : nil,
                                        onReact: message.actions.react
                                            ? { glyph in
                                                afterEmergencyCertified {
                                                    react(to: message, with: glyph)
                                                }
                                            }
                                            : nil,
                                        onPickReaction: message.actions.react
                                            ? { afterEmergencyCertified { reactingMessage = message } }
                                            : nil,
                                        recentReactions: ReactionEmoji.recent(from: recentReactions),
                                        onReply: message.actions.reply
                                            ? { startReply(to: message) }
                                            : nil,
                                        quoteName: message.reply.flatMap(quoteName(for:)),
                                        onOpenQuote: message.reply?.targetID.map { target in
                                            { Task { await openQuote(target) } }
                                        }
                                    )
                                    // Every bubble measures a UITextView, so
                                    // an unrelated invalidation (a radio
                                    // snapshot, a keystroke in the composer)
                                    // would otherwise re-measure the whole
                                    // non-lazy transcript.
                                    .equatable()
                                    .modifier(
                                        ReplySwipe(
                                            isOutbound: message.isOutbound,
                                            onReply: message.actions.reply
                                                ? { startReply(to: message) }
                                                : nil
                                        )
                                    )
                                    .background {
                                        // Full width, past the transcript's
                                        // margins, but never above or below the
                                        // row, where neighbors would cover it.
                                        conversation.security.tint
                                            .opacity(highlightedMessageID == message.id ? 0.14 : 0)
                                            .padding(.horizontal, -16)
                                            .allowsHitTesting(false)
                                    }
                                    .padding(.top, presentation.topSpacing)
                                    .id(item.id)
                                case let .dateSeparator(_, date):
                                    TranscriptDateSeparator(date: date)
                                        .id(item.id)
                                case let .gap(_, messages):
                                    GapPlaceholderBubble(
                                        count: messages.count,
                                        reservesAvatarGutter: isGroup,
                                        onRequest: messages.first?.actions.requestMissing == true
                                            ? { afterEmergencyCertified { requestMissing(messages) } }
                                            : nil
                                    )
                                    .padding(.top, MessagePresentation.looseSpacing)
                                    .id(item.id)
                                }
                            }
                            if transcript.hasNewer {
                                TranscriptEdgeSpinner(isLoading: transcript.isLoadingNewer)
                                    .id(Self.newerEdgeID)
                            }
                            Color.clear
                                .frame(height: 1)
                                .id(Self.bottomAnchorID)
                        }
                        .padding()
                    }
                    .defaultScrollAnchor(.bottom)
                    // Keyboard show/hide resizes the container; keep the
                    // reader's distance from the bottom constant instead of
                    // the default top-anchored offset, which hides the
                    // newest messages behind the keyboard.
                    .defaultScrollAnchor(.bottom, for: .sizeChanges)
                    .scrollPosition($scrollPosition)
                    .onScrollGeometryChange(for: TranscriptScrollMetrics.self) { geometry in
                        // One observer for both edges. A second would be a
                        // second state write into the same layout pass, and
                        // whole-point granularity on both keeps sub-pixel
                        // measurement jitter out of a state-write → layout →
                        // state-write feedback loop.
                        TranscriptScrollMetrics(
                            distanceFromBottom: max(
                                0,
                                geometry.contentSize.height - geometry.visibleRect.maxY
                            ).rounded(),
                            overscrollAboveTop: max(
                                0,
                                -(geometry.contentOffset.y + geometry.contentInsets.top)
                            ).rounded(),
                            viewportHeight: geometry.containerSize.height.rounded(),
                            contentHeight: geometry.contentSize.height.rounded(),
                            offsetFromContentTop: (geometry.contentOffset.y
                                + geometry.contentInsets.top).rounded(),
                            bottomInset: geometry.contentInsets.bottom.rounded()
                        )
                    } action: { previous, metrics in
                        scroll.distanceFromBottom = metrics.distanceFromBottom
                        updateFollowState(
                            distanceFromBottom: metrics.distanceFromBottom,
                            userDriven: scroll.userIsScrolling
                        )
                        // The composer growing with its draft changes only the
                        // inset, not the container, so the bottom anchor above
                        // does not move the transcript. Following the live edge
                        // is what keeps the newest message clear of the composer.
                        if metrics.bottomInset != previous.bottomInset,
                           scroll.followsLatestMessage, !scroll.userIsScrolling {
                            scheduleScrollToBottom(proxy, animated: false)
                        }
                        respondToScroll(metrics, proxy: proxy)
                    }
                    .onScrollPhaseChange { _, phase in
                        switch phase {
                        case .tracking, .interacting, .decelerating:
                            scroll.isSettled = false
                            scroll.userIsScrolling = true
                            updateFollowState(
                                distanceFromBottom: scroll.distanceFromBottom,
                                userDriven: true
                            )
                        case .idle:
                            scroll.isSettled = true
                            scroll.userIsScrolling = false
                            // One page per gesture; a new gesture re-arms it.
                            scroll.pagedThisGesture = false
                            // Nothing is moving, so neither the prepend's
                            // restore nor the trim's has anything to fight.
                            // A prepend chains its own trim once its restore
                            // has landed, so only one of these runs here.
                            if !applyPendingOlderPage() {
                                trimTranscriptIfNeeded()
                            }
                        case .animating:
                            scroll.isSettled = false
                            scroll.userIsScrolling = false
                        }
                    }
                    .onChange(of: scrollToBottomRequest) { _, _ in
                        scheduleScrollToBottom(proxy, animated: transcript.hasLoadedOnce)
                    }
                    .onChange(of: revealRequest) { _, request in
                        guard let id = request.messageID else { return }
                        withAnimation {
                            proxy.scrollTo(id, anchor: request.anchor)
                        }
                    }
                    .onChange(of: restoreAnchor) { _, anchor in
                        guard let id = anchor.messageID else { return }
                        // After a page lands above the reader, put the row they
                        // were looking at back where it was. Never animated:
                        // this is a correction, not a movement. The hop lets
                        // SwiftUI measure the new rows before the target is
                        // resolved, the same deferral the bottom scroll uses.
                        DispatchQueue.main.async {
                            proxy.scrollTo(id, anchor: anchor.anchor)
                            guard anchor.thenScrollToBottom else { return }
                            // Chained rather than requested alongside: issued
                            // together the two resolve in one tick and the
                            // pre-position wins, stopping the transcript short
                            // of the live edge it was asked to return to.
                            DispatchQueue.main.async {
                                withAnimation {
                                    proxy.scrollTo(Self.bottomAnchorID, anchor: .bottom)
                                }
                            }
                        }
                    }
                }
                .frame(maxHeight: .infinity)
                .overlay(alignment: .bottom) {
                    // The animation is installed inside the overlay, over the
                    // button alone. `hasNewer` flips inside the window edits
                    // that suppress animation, and those edits move transcript
                    // rows in the same update: an `.animation` wrapping the
                    // scroll view would animate that movement too, which is
                    // the correction the suppression exists to hide. Up here
                    // it reaches nothing but the button, which moves no rows
                    // and feeds nothing to the scroll restore.
                    Group {
                        if transcript.hasNewer {
                            JumpToLatestButton { Task { await jumpToLatest() } }
                                .transition(.move(edge: .bottom).combined(with: .opacity))
                        }
                    }
                    .animation(UMSHAnimation.accessory, value: transcript.hasNewer)
                }
            }
        }
    }

    /// The transcript with its composer and header, and what keeps them
    /// current.
    private var thread: some View {
        transcriptContent
        // The composer floats over the transcript rather than sitting below
        // it, so the newest messages run to the bottom of the screen and pass
        // under the bar as they scroll—as in Messages. An inset rather than
        // an overlay, so the scroll view keeps its content clear of the bar on
        // its own, and the empty and loading states get the same treatment.
        .safeAreaInset(edge: .bottom) {
            MessageComposer(
                draft: $draft,
                placeholder: "Message \(conversation.title)",
                security: composesSecret ? .forwardSecret : conversation.security,
                blocked: composerBlock,
                canSend: canSendNow,
                reply: replyTarget.map { target in
                    ComposerReply(name: replyName(for: target), line: MessageQuote.oneLine(target.body))
                },
                cancelReply: { replyTarget = nil },
                focusRequest: composerFocusRequest,
                send: { await send() }
            )
            .safeAreaInset(edge: .top) {
                if let draftError {
                    OperationFailureView(error: draftError, retry: persistDraft)
                        .padding(.horizontal)
                }
            }
            .task(id: draft) {
                try? await Task.sleep(for: .milliseconds(250))
                guard !Task.isCancelled else { return }
                await persistDraft()

            }
            .onChange(of: draft, initial: true) { settleSecretDraft() }
            .onChange(of: draftAdditions, initial: true) { takeInDraftAdditions() }
            .onChange(of: holdsSecret) { settleSecretDraft() }
        }
        // A conversation is a place, not a tab: Messages gives the transcript
        // the whole screen, and the way back is the navigation bar. Beside
        // the list it shares the screen, and the tabs stay.
        .toolbarVisibility(placement == .pushed ? .hidden : .automatic, for: .tabBar)
        .navigationTitle(conversation.title)
        .navigationBarTitleDisplayMode(.inline)
        // Keyed on the revision, so a reload that changed no messages here—
        // a peer heard, another conversation's traffic, this one being marked
        // read—costs nothing.
        .task(id: conversation.messageRevision) { await refreshTranscript() }
        // An edit or resend window closing, or the time to ask for missing
        // parts running out, changes what a row offers but nothing in
        // storage, so no revision brings it: read again just past it. The
        // continuous clock keeps counting while the phone sleeps.
        .task(id: transcript.nextActionExpiry) {
            guard let expiry = transcript.nextActionExpiry else { return }
            let wait = max(0, expiry.timeIntervalSinceNow) + 0.001
            do {
                try await Task.sleep(for: .seconds(wait), clock: .continuous)
            } catch {
                return
            }
            await refreshTranscript(force: true)
        }
        .onChange(of: transcript.messages) { _, messages in
            dropUnrepliableReplyTarget(in: messages)
            markReadIfSeen()
        }
        // The count can land after the messages it counts, and messages that
        // came while the app was away are seen on its return.
        .onChange(of: conversation.unreadCount) { markReadIfSeen() }
        .onChange(of: scenePhase) {
            markReadIfSeen()
            reportVisibility()
        }
        .onChange(of: isOnScreen) { markReadIfSeen() }
        // Needed again after it was not: the agreement was dropped, as an
        // identity change drops it, so the warning comes back.
        .onChange(of: groupConversation?.needsEmergencyAgreement) { previous, needs in
            if previous == false, needs == true { agreedHere = false }
        }
        // Deliveries are what move a held route's record, so a new revision
        // is when the offer to replace it may have come due.
        .task(id: conversation.messageRevision) { await checkLearnedPathOffer() }
        .sheet(item: $learnedPathOffer) { offer in
            LearnedPathPromptSheet(peer: offer.peer, route: offer.route, actions: peerActions)
        }
        .onAppear {
            isOnScreen = true
            reportVisibility()
        }
        .onDisappear {
            isOnScreen = false
            reportVisibility()
            // Hand the final text to the runtime-owned draft store even when
            // navigation cancels the view's debounce task.
            let text = draft
            let address = conversation.conversationAddress
            let saveDraft = messageActions.saveDraft
            Task { _ = await saveDraft(address, text) }
        }
        // The header is this view's own rather than the navigation bar's. An
        // inline bar squeezes its principal item into the height it would
        // rather give—around 67pt of content—which is not enough for an
        // avatar and a name at the sizes Messages uses. This is the same
        // arrangement as the composer at the other edge, and being a safe-area
        // inset it starts below the status bar, clear of the Dynamic Island.
        // Not pushed, the bar stays for what it carries there: the sidebar
        // button, the radio and the inspector's button.
        .toolbar(placement == .pushed ? .hidden : .automatic, for: .navigationBar)
        .safeAreaInset(edge: .top) { header }
        .windowTitle(conversation.title)
        .background {
            if placement == .pushed { InteractivePopGestureRestorer() }
        }
        .modifier(ConversationInfoPresentation(
            placement: placement,
            isPresented: infoPresented ?? $showsInfoHere,
            sheet: { conversationInfoSheet },
            inspector: { conversationInspector }
        ))
        // Published only while this transcript is the one being read, for
        // the peer page's reason: several can be alive in one scene—in a
        // hidden tab, under a push, beside a peer page—and SwiftUI does not
        // say which of several scene values wins.
        .background {
            if answersMenuBar {
                Color.clear
                    .focusedSceneValue(\.conversationCommands, conversationCommands)
            }
        }
    }

    // Apart from `thread` and `transcriptContent` because the compiler checks
    // each as one expression, and the whole is more than it will take on.
    var body: some View {
        thread
        .sheet(item: $inspectedMember, onDismiss: {
            // The warning is this conversation's, so the member sheet steps
            // aside for it.
            guard let action = certifyAfterMemberSheet else { return }
            certifyAfterMemberSheet = nil
            afterEmergencyCertified(action)
        }) { inspected in
            // Resolved here rather than at the tap, so an identity arriving
            // while the sheet is open reaches it.
            let member = member(hint: inspected.hint, nodeHint: inspected.nodeHint)
            NavigationStack {
                GroupMemberSheet(
                    member: member,
                    knownPeer: memberPeer(for: member),
                    requestIdentity: groupConversation.map { conversation in
                        { hint in
                            // Asking goes out over the group, so on
                            // EMERGENCY it waits for the warning.
                            if needsEmergencyCertification {
                                certifyAfterMemberSheet = { requestMemberIdentity(conversation, hint) }
                                inspectedMember = nil
                                return
                            }
                            try await groupActions.requestMemberIdentity(conversation, hint)
                        }
                    },
                    dismiss: { inspectedMember = nil },
                    conversations: $conversations,
                    radioSnapshot: radioSnapshot,
                    peerActions: peerActions,
                    messageActions: messageActions
                )
            }
        }
        .sheet(item: $inspectedMessage) { message in
            NavigationStack {
                MessageDetailsSheet(
                    message: message,
                    renderRepeaterHint: peerActions.renderRepeaterHint,
                    peerBrowsing: peerBrowsing,
                    identifyRepeater: peerActions.identifyRepeater
                ) { inspectedMessage = nil }
            }
        }
        .failureAlert($failure)
        .sheet(item: $editingMessage) { message in
            MessageEditSheet(
                originalBody: message.body,
                text: $editDraft,
                save: { newBody in
                    editingMessage = nil
                    await edit(message, newBody: newBody)
                },
                cancel: { editingMessage = nil }
            )
        }
        .sheet(item: $reactingMessage) { message in
            EmojiReactionSheet { emoji in
                reactingMessage = nil
                recentReactions = ReactionEmoji.recent(recentReactions, picking: emoji)
                sendReaction { try await messageActions.react(conversation, message, .other(cluster: emoji)) }
            } cancel: {
                reactingMessage = nil
            }
        }
        // Turning the warning down before a send, by Cancel or a swipe,
        // leaves EMERGENCY too. The draft stays. Turned down before anything
        // else, it just drops what was waiting. Agreed to but not taken by
        // the core, it drops what was waiting and says why.
        .sheet(isPresented: $showsEmergencyWarning, onDismiss: {
            let wasSend = certifiedAction == nil
            certifiedAction = nil
            if let notice = certificationFailure {
                certificationFailure = nil
                failure = notice
            } else if wasSend, !agreedHere {
                leaveConversation()
            }
        }) {
            EmergencyWarningSheet(sends: certifiedAction == nil) {
                do {
                    try groupActions.certifyEmergency()
                    agreedHere = true
                } catch {
                    certificationFailure = FailureNotice(
                        certifiedAction == nil
                            ? Self.messageNotSentTitle
                            : String(localized: "Not Sent", comment: "Alert title: a request could not go out."),
                        error
                    )
                    showsEmergencyWarning = false
                    return
                }
                showsEmergencyWarning = false
                if let action = certifiedAction {
                    certifiedAction = nil
                    action()
                } else {
                    Task { await send() }
                }
            } cancel: {
                showsEmergencyWarning = false
            }
        }
        .confirmationDialog(
            "Delete This Message?",
            isPresented: Binding(
                get: { deletingMessage != nil },
                set: { if !$0 { deletingMessage = nil } }
            ),
            titleVisibility: .visible
        ) {
            Button(role: .destructive) {
                if let message = deletingMessage {
                    deletingMessage = nil
                    Task { await delete(message) }
                }
            } label: {
                Text(
                    "Delete for Everyone",
                    comment: "Button: deletes a sent message from every recipient's transcript, not only this phone's."
                )
            }
        } message: {
            Text(deleteMessageWarning)
        }
        // Confirmed rather than fired on the tap: the badge sits right where
        // a finger rests while scrolling, and a resend puts frames on the
        // air—never something a stray touch should do. What the tap means
        // depends on the failure's age. A recent one goes out again as
        // itself, invisible to anyone who already has it; an old one can
        // only go out as a genuinely new message. One that went under forward
        // secrecy never quietly goes without it: going without is its own
        // choice.
        .confirmationDialog(
            resendingMessage?.actions.resend == .asNew
                ? String(
                    localized: "Resend This Message?",
                    comment: "Title of the dialog that sends an old undelivered message again as a new one."
                )
                : String(
                    localized: "Retry Sending Message?",
                    comment: "Title of the dialog that sends a recent undelivered message again."
                ),
            isPresented: Binding(
                get: { resendingMessage != nil },
                set: { if !$0 { resendingMessage = nil } }
            ),
            titleVisibility: .visible
        ) {
            if let message = resendingMessage {
                Button {
                    resendingMessage = nil
                    resend(message, forwardSecret: message.isForwardSecret)
                } label: {
                    if message.actions.resend == .inPlace {
                        Text("Try Again", comment: "Button: send a recent undelivered message again.")
                    } else {
                        Text("Resend", comment: "Button: send an old undelivered message again as a new one.")
                    }
                }
                if message.isForwardSecret {
                    Button {
                        resendingMessage = nil
                        resend(message, forwardSecret: false)
                    } label: {
                        Text(
                            "Send Without PFS",
                            comment: "Button: send an undelivered message again without perfect forward secrecy. PFS is an acronym and is not translated."
                        )
                    }
                }
            }
        }
    }

    /// What the header opens: the peer's own page, or the group behind a
    /// group conversation.
    private var conversationInfoSheet: some View {
        NavigationStack {
            Group {
                if case let .direct(direct) = conversation {
                    // The node's own page: everything this phone knows
                    // about who is on the other end, with this
                    // conversation's switch and Clear Messages folded in.
                    PeerDetailView(
                        peer: direct.peer,
                        radioSnapshot: .constant(radioSnapshot),
                        conversations: $conversations,
                        actions: peerActions,
                        messageActions: messageActions,
                        returnToConversation: { showsConversationInfo = false }
                    )
                    .environment(\.showOnMap, showOnMapClosingInfo)
                } else if let groupConversation {
                    // The group's own page, with this chat's switch and
                    // Clear Messages folded in, as a peer's page is.
                    GroupDetailView(
                        group: groupConversation.group,
                        groupConversations: [groupConversation],
                        actions: groupPageActions,
                        messageActions: messageActions,
                        returnToConversation: { showsConversationInfo = false }
                    )
                }
            }
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { showsConversationInfo = false }
                }
            }
        }
    }

    /// The same, beside the transcript: the peer page's first part, or the
    /// group's page, so the conversation stays readable while it is open.
    private var conversationInspector: some View {
        NavigationStack {
            Group {
                if case let .direct(direct) = conversation {
                    PeerDetailView(
                        peer: direct.peer,
                        radioSnapshot: .constant(radioSnapshot),
                        conversations: $conversations,
                        actions: peerActions,
                        messageActions: messageActions,
                        returnToConversation: { showsConversationInfo = false },
                        layout: .inspector
                    )
                    .environment(\.showOnMap, showOnMapClosingInfo)
                } else if let groupConversation {
                    GroupDetailView(
                        group: groupConversation.group,
                        groupConversations: [groupConversation],
                        actions: groupPageActions,
                        messageActions: messageActions,
                        returnToConversation: { showsConversationInfo = false }
                    )
                }
            }
            .navigationBarTitleDisplayMode(.inline)
        }
        .inspectorColumnWidth(min: 320, ideal: 360, max: 480)
    }

    /// Put the transcript away, as declining the EMERGENCY warning does:
    /// back to the list, or the window closed when it is the only thing in
    /// it.
    private func leaveConversation() {
        switch placement {
        case .pushed: dismiss()
        case .splitDetail: leave?()
        case .window: dismissWindow()
        }
    }

    /// Counts this transcript as read while it is on screen in a scene that
    /// is not in the background. A window left open behind another neither
    /// disappears nor marks anything read, so it must not hold banners back.
    private func reportVisibility() {
        let visible = isOnScreen && scenePhase != .background
        guard visible != isReportedVisible else { return }
        isReportedVisible = visible
        if visible {
            visibleConversationReporter.appeared(conversation.conversationAddress)
        } else {
            visibleConversationReporter.disappeared(conversation.conversationAddress)
        }
    }

    /// Whether the menu bar's Chat menu acts on this transcript: it is on
    /// screen and nothing of its own is up over it, save the peer or group
    /// that Show Info toggles.
    private var answersMenuBar: Bool {
        isOnScreen
            && inspectedMember == nil && inspectedMessage == nil
            && editingMessage == nil && learnedPathOffer == nil
            && deletingMessage == nil && resendingMessage == nil
            && !showsEmergencyWarning
            && failure == nil && certificationFailure == nil
    }

    /// What the menu bar can do to this conversation.
    private var conversationCommands: ConversationCommandActions {
        // The newest message from someone else, when the window reaches the
        // newest message at all: a window scrolled back into history does
        // not know which one that is.
        var replyToLatest: (@MainActor () -> Void)?
        var replyTarget: AnyHashable?
        if !transcript.hasNewer,
           let latest = transcript.messages.last(where: { !$0.isOutbound && $0.actions.reply }) {
            replyToLatest = { startReply(to: latest) }
            replyTarget = AnyHashable(latest)
        }
        return ConversationCommandActions(
            key: [AnyHashable(conversation.id), replyTarget, AnyHashable(requestDelete != nil)],
            replyToLatest: replyToLatest,
            toggleInfo: { showsConversationInfo.toggle() },
            delete: requestDelete
        )
    }

    /// What the group page opened from this chat can do. The switch works
    /// even where no management actions were handed in, since the chat
    /// carries its own.
    private var groupPageActions: GroupActions {
        var actions = groupManagementActions
        if actions.setNotifications == nil {
            actions.setNotifications = groupActions.setNotifications
        }
        return actions
    }

    /// Whether the peer or group is showing, wherever that is held.
    private var showsConversationInfo: Bool {
        get { infoPresented?.wrappedValue ?? showsInfoHere }
        nonmutating set {
            if let infoPresented {
                infoPresented.wrappedValue = newValue
            } else {
                showsInfoHere = newValue
            }
        }
    }

    /// The map opens behind this sheet, so the sheet goes first.
    private var showOnMapClosingInfo: (@MainActor (PeerSummary) -> Void)? {
        guard let showOnMap else { return nil }
        return { peer in
            showsConversationInfo = false
            showOnMap(peer)
        }
    }

    /// Who the conversation is with, floating over the transcript: the avatar
    /// with the name tucked up under it, and the way back on the left.
    private var header: some View {
        ZStack {
            // Boxed in from both sides so a long name truncates inside its
            // pill rather than running under the back button and off the
            // screen. The minimum clears the back control at its widest—
            // chevron plus a "99+" pill.
            HStack(spacing: 0) {
                Spacer(minLength: 72)
                Button {
                    showsConversationInfo = true
                } label: {
                    // The name overlaps the avatar, as in Messages, so the two
                    // read as one piece rather than as a caption under a
                    // picture.
                    VStack(spacing: -6) {
                        Group {
                            if let peer {
                                PeerAvatar(peer: peer, diameter: 54)
                            } else if let groupConversation {
                                GroupAvatar(group: groupConversation.group, size: 54)
                            }
                        }
                        .zIndex(1)
                        ConversationTitlePill(title: conversation.title)
                    }
                }
                .buttonStyle(.plain)
                .accessibilityLabel("\(conversation.title) details")
                Spacer(minLength: 72)
            }

            // Beside the list or alone in a window there is nothing to go
            // back to.
            if placement == .pushed {
                HStack {
                    UnreadBackButton(unreadElsewhere: unreadElsewhere)
                    Spacer()
                }
            }
        }
        .padding(.horizontal, 12)
        // Room below the controls for the bar to fade out in.
        .padding(.bottom, 22)
        .fadingBar(edge: .top, fadeLength: 22)
    }

    /// The core trims the text, and refuses an edit that is empty or
    /// changes nothing.
    private func edit(_ message: ChatMessageSummary, newBody: String) async {
        await $failure.attempt(String(
            localized: "Edit Not Sent",
            comment: "Alert title: an edit of a message did not go out. The message says why."
        )) {
            try await messageActions.edit(conversation, message, newBody)
        }
    }

    private func delete(_ message: ChatMessageSummary) async {
        await $failure.attempt(String(
            localized: "Deletion Not Sent",
            comment: "Alert title: taking back a message did not go out. The message says why."
        )) {
            try await messageActions.delete(conversation, message)
        }
    }

    /// A resend that goes as the message itself adds no row, so the reader
    /// stays put and the row's own delivery caption is the progress report.
    /// One that goes as a new message replaces the failed bubble with the
    /// same words as the newest message, and the transcript follows them to
    /// the bottom the way it follows any send.
    private func resend(_ message: ChatMessageSummary, forwardSecret: Bool) {
        let title = String(
            localized: "Not Resent",
            comment: "Alert title: an undelivered message was not sent again. The message says why."
        )
        Task {
            do {
                if try await messageActions.resend(conversation, message, forwardSecret) == .asNew {
                    await followNewMessage()
                }
            } catch let error as MobileAppError {
                // Kept as a new message, marked as not delivered.
                if case .MessageNotQueued = error { await followNewMessage() }
                failure = FailureNotice(title, error)
            } catch {
                failure = FailureNotice(title, error)
            }
        }
    }

    /// Carry the reader to a message just added at the bottom.
    private func followNewMessage() async {
        if transcript.hasNewer {
            // Sent from up in the history, where the new message is not
            // even loaded. Bring the live edge in and land on it, rather
            // than scrolling to the bottom of a window that does not hold
            // it.
            await landAtLiveEdge()
        } else {
            // An explicit navigation to the new item, unlike a passive
            // update while reading older history.
            scroll.followsLatestMessage = true
            scrollToBottomRequest += 1
        }
    }

    /// Whether a transmission here waits for the `EMERGENCY` warning: the
    /// core's word, until the user agrees here and the conversation is read
    /// again saying so.
    private var needsEmergencyCertification: Bool {
        groupConversation?.needsEmergencyAgreement == true && !agreedHere
    }

    /// Run `action` now, or once the user agrees to the `EMERGENCY` warning.
    private func afterEmergencyCertified(_ action: @escaping () -> Void) {
        guard needsEmergencyCertification else {
            action()
            return
        }
        certifiedAction = action
        showsEmergencyWarning = true
    }

    /// Ask a member to identify themselves, from here rather than from their
    /// sheet when the warning came between.
    private func requestMemberIdentity(_ conversation: GroupConversationSummary, _ hint: Data) {
        Task {
            await $failure.attempt(
                String(localized: "Not Sent", comment: "Alert title: a request could not go out.")
            ) {
                try await groupActions.requestMemberIdentity(conversation, hint)
            }
        }
    }

    /// Fire-and-forget: the engine flips the gap to a spinner while it asks.
    private func requestMissing(_ messages: [ChatMessageSummary]) {
        Task {
            await $failure.attempt(String(
                localized: "Messages Not Requested",
                comment: "Alert title: asking for missing messages did not go out. The message says why."
            )) {
                try await messageActions.requestMissing(conversation, messages)
            }
        }
    }

    /// Ask for a message's missing parts. Fire-and-forget: they fill in as
    /// they come.
    private func requestParts(_ message: ChatMessageSummary) {
        Task {
            let title = String(
                localized: "Parts Not Requested",
                comment: "Alert title: asking for a message's missing parts did not go out. The message says why."
            )
            var asked = true
            let went = await $failure.attempt(title) {
                asked = try await messageActions.requestParts(conversation, message)
            }
            if went && !asked {
                failure = FailureNotice(
                    title: title,
                    message: String(
                        localized: "The sender can no longer be asked for them.",
                        comment: "Alert message: the sender no longer keeps the message, or cannot be reached."
                    )
                )
            }
        }
    }

    /// A reaction is fire-and-forget from the transcript's point of view: it
    /// adds no row to follow, so nothing scrolls and the reader stays put.
    /// Picking the reaction already ours takes it back; the core decides
    /// which from the message as it stands, not as this menu was drawn. An
    /// emoji lately picked goes as itself, so it never takes back one of ours
    /// that only reads the same.
    private func react(to message: ChatMessageSummary, with glyph: String) {
        let kind = ReactionEmoji.kind(for: glyph)
        if case .other = kind, message.myReaction?.glyph != glyph {
            sendReaction { try await messageActions.react(conversation, message, kind) }
        } else {
            sendReaction { try await messageActions.toggleReaction(conversation, message, kind) }
        }
    }

    private func sendReaction(_ send: @escaping () async throws -> Void) {
        Task {
            await $failure.attempt(String(
                localized: "Reaction Not Sent",
                comment: "Alert title: a reaction to a message did not go out. The message says why."
            )) {
                try await send()
            }
        }
    }

    /// Bring the window up to date with storage.
    ///
    /// What "up to date" means depends on where the reader is. Following the
    /// live edge, the window *slides* there—a re-read of the extent it
    /// already holds would strand a follower behind a batch that landed more
    /// messages than the window has slack for. Reading history, the extent is
    /// re-read in place instead, so edits, deletions and delivery changes
    /// appear without the ground moving.
    ///
    /// `force` reads again even at the revision already held, for a change
    /// that moved nothing in storage.
    private func refreshTranscript(force: Bool = false) async {
        let revision = conversation.messageRevision
        guard force || transcript.loadedRevision != revision else { return }
        let address = conversation.conversationAddress

        guard transcript.hasLoadedOnce, let oldest = transcript.oldestCursor else {
            let page = await transcriptLoader.newest(address, TranscriptWindow.pageSize)
            guard isCurrent(revision) else { return }
            // The scroll view is built for the first time around this content,
            // so its bottom anchor opens on the newest message with no scroll
            // command to race the layout of a whole page of bubbles.
            transcript.replace(with: page, revision: revision)
            await fillViewportIfShort()
            return
        }

        if scroll.followsLatestMessage && !transcript.hasNewer {
            let page = await transcriptLoader.newest(address, TranscriptWindow.pageSize)
            guard isCurrent(revision) else { return }
            transcript.replace(with: page, revision: revision)
            scrollToBottomRequest += 1
            return
        }

        // Re-read exactly what is held. With unloaded messages already beyond
        // the window, asking for slack would creep the bottom edge forward on
        // every refresh with rows the reader never asked to see.
        let slack = transcript.hasNewer ? 0 : 32
        let page = await transcriptLoader.newer(
            address,
            oldest,
            true,
            min(transcript.messages.count + slack, TranscriptWindow.capacity)
        )
        guard isCurrent(revision) else { return }
        transcript.replace(with: page, revision: revision)
    }

    /// Whether a page read at `revision` may still be applied.
    ///
    /// Two tasks refresh the transcript—one keyed on the revision, one on
    /// the next action expiry—and a new revision cancels only the first. A
    /// page read before the revision moved would otherwise land on top of
    /// the newer one and hold until the next revision.
    private func isCurrent(_ revision: Int) -> Bool {
        !Task.isCancelled && revision == conversation.messageRevision
    }

    /// Page backward until the content is at least tall enough to scroll.
    ///
    /// A window shorter than the viewport cannot be pulled, so the gesture that
    /// would load more history can never happen—the reader would be stuck
    /// with whatever the first page held and no way to ask for the rest.
    private func fillViewportIfShort() async {
        guard transcript.hasOlder, !transcript.isLoadingOlder else { return }
        guard scroll.contentHeight > 0, scroll.viewportHeight > 0 else { return }
        guard scroll.contentHeight < scroll.viewportHeight else { return }
        await loadOlder()
    }

    /// Take one page of older messages.
    ///
    /// No scroll correction: the rows land above the reader and
    /// `defaultScrollAnchor(.bottom, for: .sizeChanges)` holds the content
    /// already on screen where it is. Issuing a `scrollTo` here instead would
    /// land mid-gesture and cancel the very flick that asked for the page.
    ///
    /// The anchor only compensates when nothing else is steering the offset,
    /// though. A finger down, momentum, or the rubber-band settle all move the
    /// viewport toward a point in the *old* content, and a prepend applied
    /// under any of them dumps the reader a page up the history—so a page
    /// that arrives while the transcript is moving is parked and applied by
    /// the phase handler once it comes to rest.
    private func loadOlder() async {
        guard transcript.hasOlder, !transcript.isLoadingOlder else { return }
        guard let oldest = transcript.oldestCursor else { return }
        transcript.isLoadingOlder = true

        let page = await transcriptLoader.older(
            conversation.conversationAddress,
            oldest,
            TranscriptWindow.pageSize
        )
        // The window may have been replaced while the read was in flight
        // (jump-to-latest, focus). Rows older than a cursor the window no
        // longer starts at belong to nothing on screen.
        guard !Task.isCancelled, !page.messages.isEmpty,
              transcript.oldestCursor == oldest else {
            transcript.isLoadingOlder = false
            return
        }
        if scroll.isSettled {
            applyOlderPage(page)
        } else {
            scroll.pendingOlderPage = .init(page: page, front: oldest)
        }
    }

    /// Apply a page that arrived while the transcript was moving. Reports
    /// whether it did, since the restore it schedules has to finish before
    /// anything else may measure the reader's position.
    @discardableResult
    private func applyPendingOlderPage() -> Bool {
        guard let pending = scroll.pendingOlderPage else { return false }
        scroll.pendingOlderPage = nil
        guard transcript.oldestCursor == pending.front else {
            transcript.isLoadingOlder = false
            return false
        }
        applyOlderPage(pending.page)
        return true
    }

    private func applyOlderPage(_ page: TranscriptPage) {
        let offsetBefore = scroll.offsetFromContentTop
        let heightBefore = scroll.contentHeight
        var transaction = Transaction()
        transaction.disablesAnimations = true
        withTransaction(transaction) {
            transcript.prepend(page)
            transcript.isLoadingOlder = false
        }
        // However much the content grew above the viewport is exactly how far
        // the rows on screen moved down; putting the offset there is what
        // holds them still. Trimming waits for that to land: it measures where
        // the reader is, and until the restore runs that is the old position.
        restoreViewport(
            to: { heightAfter in offsetBefore + (heightAfter - heightBefore) },
            then: { trimTranscriptIfNeeded() }
        )
    }

    /// Put the viewport back over the rows it was showing after the window was
    /// edited around it.
    ///
    /// SwiftUI's scroll anchors do not compensate for content growing above a
    /// transcript resting at its top—the new rows land above offset zero and
    /// the viewport ends up a page back in the history—so the offset is
    /// restored arithmetically instead, from the one fact layout has to settle
    /// first: the content's new height. The hop waits for that layout;
    /// `target` then computes the offset that leaves the same rows on screen.
    /// Setting an absolute offset also cannot double-correct if an anchor did
    /// compensate.
    private func restoreViewport(
        attempt: Int = 0,
        to target: @escaping (_ contentHeightAfter: CGFloat) -> CGFloat,
        then completion: (() -> Void)? = nil
    ) {
        let heightBefore = scroll.contentHeight
        DispatchQueue.main.async {
            // The geometry observer reports the post-edit height once layout
            // runs. If it has not yet, give it another turn—but never stall
            // forever on an edit that happened not to change the height.
            if scroll.contentHeight == heightBefore, attempt < 3 {
                restoreViewport(attempt: attempt + 1, to: target, then: completion)
                return
            }
            var transaction = Transaction()
            transaction.disablesAnimations = true
            withTransaction(transaction) {
                scrollPosition.scrollTo(y: target(scroll.contentHeight))
            }
            guard let completion else { return }
            // One more turn, so whatever runs next reads the position this
            // scroll produced rather than the one it replaced.
            DispatchQueue.main.async(execute: completion)
        }
    }

    /// Give back the newest messages once the window has outgrown its budget.
    ///
    /// Deferred to a resting transcript on purpose: this shrinks the content
    /// below the reader, which the bottom scroll anchor answers by pulling
    /// everything up, so it needs a correction—and a correction is only
    /// invisible when nothing is moving.
    private func trimTranscriptIfNeeded() {
        guard transcript.exceedsCapacity, !transcript.isLoadingOlder else { return }
        // Only while the reader is up near the top, which is where paging
        // backward leaves them: everything trimmed is then far below the
        // viewport. An over-capacity window is not worth touching someone's
        // reading position for, and the next pause at the top collects it.
        guard scroll.distanceFromTop <= Self.trimProximityToTop else { return }
        let offsetBefore = scroll.offsetFromContentTop
        var transaction = Transaction()
        transaction.disablesAnimations = true
        var trimmed = false
        withTransaction(transaction) { trimmed = transcript.trimToCapacity() }
        guard trimmed else { return }
        // Content removed below the viewport moves nothing above it: the
        // right offset afterwards is the one it already had.
        restoreViewport { _ in offsetBefore }
    }

    /// Take one page of newer messages. Nothing to restore: the rows land below
    /// the viewport, where they move nothing already on screen.
    private func loadNewer() async {
        guard transcript.hasNewer, !transcript.isLoadingNewer else { return }
        guard let newest = transcript.newestCursor else { return }
        transcript.isLoadingNewer = true
        defer { transcript.isLoadingNewer = false }

        let page = await transcriptLoader.newer(
            conversation.conversationAddress,
            newest,
            false,
            TranscriptWindow.pageSize
        )
        guard !Task.isCancelled else { return }
        transcript.append(page)
    }

    /// Return to the live edge from a window that does not hold it.
    ///
    /// The window is replaced rather than paged forward—the reader may be
    /// thousands of messages back—but it is not cut to the bottom either.
    /// Pre-positioning just above the newest messages and then animating home
    /// reads as arriving somewhere, which is what the reader asked for.
    private func landAtLiveEdge() async {
        let page = await transcriptLoader.newest(
            conversation.conversationAddress,
            TranscriptWindow.pageSize
        )
        guard !Task.isCancelled, !page.messages.isEmpty else { return }
        var transaction = Transaction()
        transaction.disablesAnimations = true
        withTransaction(transaction) {
            transcript.replace(with: page, revision: conversation.messageRevision)
        }
        scroll.followsLatestMessage = true
        // Put the reader just short of the end, then glide in. The two steps
        // are chained through the restore handler rather than issued together:
        // as separate requests they resolve in the same run-loop tick and the
        // pre-position wins, leaving the transcript stopped short.
        let runway = 12
        if page.messages.count > runway {
            restoreAnchor = restoreAnchor.moved(
                to: page.messages[page.messages.count - runway].id,
                thenScrollToBottom: true
            )
        } else {
            scrollToBottomRequest += 1
        }
    }

    private func jumpToLatest() async {
        await landAtLiveEdge()
    }

    /// Open the window on a particular message, for a search result that has to
    /// be shown in its context rather than at the end of the conversation.
    func focus(messageID: String, anchor: UnitPoint = .top) async {
        guard let page = await transcriptLoader.around(
            conversation.conversationAddress,
            messageID,
            TranscriptWindow.focusRadius
        ) else { return }
        guard !Task.isCancelled else { return }
        // Off before the window is published: its bottom is not the live edge,
        // so nothing here should be chasing it.
        scroll.followsLatestMessage = false
        var transaction = Transaction()
        transaction.disablesAnimations = true
        withTransaction(transaction) {
            transcript.replace(with: page, revision: conversation.messageRevision)
        }
        restoreAnchor = restoreAnchor.moved(to: messageID, anchor: anchor)
    }

    // MARK: Replies

    /// Let go of a reply target that, read again, no longer offers a reply:
    /// the core would send the draft as plain text, so the composer must not
    /// show a quote. A target outside the window is kept as it was.
    private func dropUnrepliableReplyTarget(in messages: [ChatMessageSummary]) {
        guard let target = replyTarget,
              let current = messages.first(where: { $0.id == target.id }),
              !current.actions.reply
        else { return }
        withAnimation(UMSHAnimation.accessory) { replyTarget = nil }
    }

    private func startReply(to message: ChatMessageSummary) {
        withAnimation(UMSHAnimation.accessory) { replyTarget = message }
        composerFocusRequest += 1
    }

    /// The name `message` opens with, if it is status text.
    private func statusName(for message: ChatMessageSummary) -> String? {
        guard message.isStatus else { return nil }
        if message.isOutbound { return ownChatName }
        return isGroup ? memberName(for: message) : conversation.title
    }

    /// Who the composer says the draft replies to.
    private func replyName(for message: ChatMessageSummary) -> String {
        if message.isOutbound { return "yourself" }
        return isGroup ? memberName(for: message) : conversation.title
    }

    /// Who a quote names: me, the peer of a direct chat, or the member of a
    /// group by the same rules as their own messages' labels. A quote of a
    /// message that is not here cannot say whose it was.
    private func quoteName(for quote: MessageQuote) -> String? {
        guard quote.state != .unavailable else { return nil }
        if quote.isOutbound { return "You" }
        guard isGroup else { return conversation.title }
        return memberName(
            address: quote.senderAddress,
            handle: quote.senderHandle,
            hintLabel: quote.senderNodeHint?.text
        )
    }

    /// Show the message a quote is of: scrolled to where it is in the window,
    /// or the window opened around it, and its row flashed.
    private func openQuote(_ targetID: String) async {
        let loaded = transcript.rows.contains { $0.id == targetID }
        if loaded {
            // Leaving the live edge: nothing should pull the reader back to it.
            scroll.followsLatestMessage = false
            revealRequest = revealRequest.moved(to: targetID, anchor: .center)
        } else {
            await focus(messageID: targetID, anchor: .center)
        }
        highlightedMessageID = targetID
        try? await Task.sleep(for: .milliseconds(loaded ? 450 : 250))
        withAnimation(.easeOut(duration: 0.8)) {
            if highlightedMessageID == targetID { highlightedMessageID = nil }
        }
    }

    /// React to where the reader has got to: pull past an edge and the page
    /// behind it loads.
    private func respondToScroll(_ metrics: TranscriptScrollMetrics, proxy: ScrollViewProxy) {
        scroll.viewportHeight = metrics.viewportHeight
        scroll.contentHeight = metrics.contentHeight
        scroll.offsetFromContentTop = metrics.offsetFromContentTop
        guard scroll.userIsScrolling, !scroll.pagedThisGesture else { return }
        if metrics.overscrollAboveTop >= Self.edgePagingOverscroll, transcript.hasOlder {
            scroll.pagedThisGesture = true
            Task { await loadOlder() }
        } else if transcript.hasNewer,
                  metrics.distanceFromBottom <= Self.edgePagingDistanceFromBottom {
            scroll.pagedThisGesture = true
            Task { await loadNewer() }
        }
    }

    /// At most one scroll command per run-loop tick. After a send, both the
    /// messages change and the explicit scroll request fire together; two
    /// simultaneous animated scrollTo calls fight each other and churn
    /// layout while the transcript is still settling.
    private func scheduleScrollToBottom(_ proxy: ScrollViewProxy, animated: Bool = true) {
        guard !scrollToBottomScheduled else { return }
        scrollToBottomScheduled = true
        DispatchQueue.main.async {
            scrollToBottomScheduled = false
            if animated {
                withAnimation {
                    proxy.scrollTo(Self.bottomAnchorID, anchor: .bottom)
                }
            } else {
                proxy.scrollTo(Self.bottomAnchorID, anchor: .bottom)
            }
        }
    }

    /// Mark the conversation read through the newest message shown, while it
    /// is being looked at: on screen, the app in front, and the reader at the
    /// live edge. Called wherever one of those may have become true.
    private func markReadIfSeen() {
        guard isOnScreen, scenePhase == .active,
              let through = scroll.takeReadThrough(in: transcript, unreadCount: conversation.unreadCount)
        else { return }
        let address = conversation.conversationAddress
        let markRead = messageActions.markRead
        Task { await markRead(address, through) }
    }

    private func updateFollowState(distanceFromBottom: CGFloat, userDriven: Bool) {
        // A window with messages beyond it has no live edge to follow: reaching
        // its bottom is reaching the end of what is loaded, not the end of the
        // conversation, and re-arming here would chase a moving target.
        guard !transcript.hasNewer else {
            scroll.followsLatestMessage = false
            return
        }
        if distanceFromBottom <= Self.resumeFollowingDistance {
            scroll.followsLatestMessage = true
            markReadIfSeen()
        } else if userDriven && distanceFromBottom >= Self.stopFollowingDistance {
            scroll.followsLatestMessage = false
        }
    }

    /// Add to the composer what was added to this conversation's stored
    /// draft while it was open, so its next save keeps those words.
    private func takeInDraftAdditions() {
        let newest = draftAdditions.last?.sequence ?? 0
        defer { draftAdditionsSeen = newest }
        guard let seen = draftAdditionsSeen else { return }
        for addition in draftAdditions
        where addition.sequence > seen && addition.address == conversation.conversationAddress {
            draft = addition.added(to: draft)
        }
    }

    private func persistDraft() async {
        let text = draft
        let result = await messageActions.saveDraft(conversation.conversationAddress, text)
        guard draft == text, !Task.isCancelled else { return }
        switch result {
        case .success: draftError = nil
        case let .failure(error): draftError = error == .cancelled ? nil : error
        }
    }

    private static var messageNotSentTitle: String {
        String(
            localized: "Message Not Sent",
            comment: "Alert title: a message did not go out. The message says why."
        )
    }

    private func send() async {
        guard !isSending else { return }
        // Untrimmed, as the draft stores it: the core trims what it sends.
        let submittedDraft = draft
        guard !submittedDraft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return }
        let title = Self.messageNotSentTitle
        if let blockedReason {
            failure = FailureNotice(title: title, message: blockedReason)
            return
        }
        if needsEmergencyCertification {
            showsEmergencyWarning = true
            return
        }
        isSending = true
        defer { isSending = false }
        let replying = replyTarget
        // As the composer shows it as the button is pressed.
        let forwardSecret = composesSecret
        do {
            if let replying {
                try await messageActions.reply(conversation, replying, submittedDraft, forwardSecret)
            } else {
                try await messageActions.send(conversation, submittedDraft, forwardSecret)
            }
            await settleSent(submittedDraft, replying: replying)
        } catch let error as MobileAppError {
            // Kept, marked as not delivered: the transcript holds it now,
            // with its own way to send it again, so the composer lets go of
            // it as it would of one that went.
            if case .MessageNotQueued = error {
                await settleSent(submittedDraft, replying: replying)
            }
            failure = FailureNotice(title, error)
        } catch {
            failure = FailureNotice(title, error)
        }
    }

    /// The composer after a message it held was kept: emptied, unless more
    /// was typed while it went, and the transcript at the new message.
    private func settleSent(_ submittedDraft: String, replying: ChatMessageSummary?) async {
        if replyTarget == replying {
            withAnimation(UMSHAnimation.accessory) { replyTarget = nil }
        }
        if draft == submittedDraft {
            draft = ""
        }
        await followNewMessage()
    }

    private var isGroup: Bool { groupConversation != nil }

    private var emptyStateDescription: String {
        if let peer {
            return "Messages with \(peer.displayName) will appear here."
        }
        return "Messages sent to this group by anyone holding its key will appear here."
    }

    private var deleteMessageWarning: String {
        if let peer {
            return "A deletion is broadcast to \(peer.displayName) and cannot be undone."
        }
        return "A deletion is broadcast to everyone in this group and cannot be undone."
    }

    /// What to call whoever sent a group message, in descending order of
    /// authority: a peer we know, then the name they attached to the message,
    /// then their address, then the bare hint.
    ///
    /// The message-borne name is the sender's own unverified claim—the
    /// group MIC proves membership, not identity, so anyone with the key
    /// can write any name there. It is useful precisely when we know nothing
    /// else, and must never displace a name this phone established itself.
    private func memberName(for message: ChatMessageSummary) -> String {
        memberName(
            address: message.senderAddress,
            handle: message.senderHandle,
            hintLabel: message.senderHintLabel
        )
    }

    private func memberName(address: String?, handle: String?, hintLabel: String?) -> String {
        if let address, let peer = knownPeer(address: address) {
            return peer.displayName
        }
        if let handle, !handle.isEmpty { return handle }
        if let address { return String(address.prefix(10)) }
        guard let hintLabel else { return "Unknown member" }
        return "Member \(hintLabel)"
    }

    /// A peer this phone has saved, whether or not a direct chat with them
    /// exists.
    private func knownPeer(address: String) -> PeerSummary? {
        peers.first { $0.identity.canonicalAddress == address }
            ?? conversations.first { $0.peer.identity.canonicalAddress == address }?.peer
    }

    /// Who a member is *now*, rebuilt from the window every time this view
    /// updates rather than captured when their avatar was tapped.
    ///
    /// A group message carries a hint; the address behind it can arrive
    /// minutes later, in the identity response this sheet is the place to ask
    /// for. That response backfills the sender of every stored message from
    /// the same hint and bumps the conversation's revision, so re-reading the
    /// window is what lets an answer turn into a peer while the sheet is still
    /// open—a value captured at the tap never could.
    private func member(hint: Data, nodeHint: MeshNodeHint?) -> GroupMember {
        // Any of their messages will do once resolution has landed, since it
        // fills them all in; preferring one that names an address keeps a
        // straggler stored before that from hiding a resolved sibling.
        var chosen: ChatMessageSummary?
        for case let .message(message, _) in transcript.rows
        where message.senderHint == hint {
            if message.senderAddress != nil {
                chosen = message
                break
            }
            if chosen == nil { chosen = message }
        }
        guard let chosen else {
            // Everything they said has left the window while the sheet was
            // open. The hint is still theirs, and still worth asking about.
            return GroupMember(
                hint: hint,
                nodeHint: nodeHint,
                address: nil,
                handle: nil,
                displayName: nodeHint.map { "Member \($0.text)" } ?? "Unknown member"
            )
        }
        return GroupMember(
            hint: hint,
            nodeHint: chosen.senderNodeHint ?? nodeHint,
            address: chosen.senderAddress,
            handle: chosen.senderHandle,
            displayName: memberName(for: chosen)
        )
    }

    private func memberPeer(for member: GroupMember) -> PeerSummary? {
        guard let address = member.address else { return nil }
        return knownPeer(address: address)
    }

    /// How a sheet opened from here opens a node: the same peer page a
    /// member's sheet leads to.
    private var peerBrowsing: RemotePeerBrowsing {
        RemotePeerBrowsing(knownPeers: peerActions.knownPeers) { peer in
            AnyView(
                PeerDetailView(
                    peer: peer,
                    radioSnapshot: .constant(radioSnapshot),
                    conversations: $conversations,
                    actions: peerActions,
                    messageActions: messageActions
                )
            )
        }
    }

    /// Link states with no radio in hand: nothing attached, and nothing in the
    /// middle of attaching. Only these unseat the composer field. The states
    /// along the attachment pipeline—connecting, reconnecting, synchronizing
    /// and the rest—keep it, so a momentary BLE drop cannot yank the
    /// keyboard out from under a half-typed message.
    private var radioIsAbsent: Bool {
        switch radioSnapshot.linkState {
        case .idle, .unavailable, .scanning, .discovered, .waitingForRadio, .failed:
            true
        default:
            false
        }
    }

    /// Host states that are settled answers rather than steps on the way to
    /// one. `.unknown` and `.claiming` are moments in a resolution and do not
    /// unseat the field either.
    private var hostIsSettledElsewhere: Bool {
        switch radioSnapshot.hostState {
        case .unsupported, .unclaimed, .belongsToAnotherIdentity, .localIdentityUnavailable:
            true
        case .unknown, .claiming, .matchesCurrentIdentity:
            false
        }
    }

    /// Why the composer cannot take a message, if it cannot. Both cases end at
    /// the same sheet—one to attach a radio, one to set the attached one up
    /// for this identity—so both offer a way into it.
    private var composerBlock: ComposerBlock? {
        if radioIsAbsent {
            return ComposerBlock(
                reason: String(
                    localized: "Connect a companion radio to send messages",
                    comment: "Why the composer cannot send: no radio is connected."
                ),
                actionLabel: String(localized: "Connect Radio", comment: "Button: open the radio's settings to connect one.")
            )
        }
        if hostIsSettledElsewhere {
            return ComposerBlock(
                reason: String(
                    localized: "Set up this radio for the current phone identity to send messages",
                    comment: "Why the composer cannot send: the connected radio is not set up for this phone."
                ),
                actionLabel: String(localized: "Radio Settings", comment: "Button: open the connected radio's settings.")
            )
        }
        return nil
    }

    /// A session with forward secrecy is held with this conversation's peer.
    private var holdsSecret: Bool {
        forwardSecretConversations.contains(conversation.conversationAddress)
    }

    /// What is sent from the composer goes under forward secrecy: a session
    /// is held, or the draft was written under one.
    private var composesSecret: Bool {
        holdsSecret || secretDraft
    }

    /// A draft begun, or still being written, while a session is held keeps
    /// forward secrecy until it is erased; an empty one takes what is held.
    private func settleSecretDraft() {
        secretDraft = !draft.isEmpty && (secretDraft || holdsSecret)
    }

    /// Whether a message sent this instant can actually go somewhere. False
    /// through the transient link states, where the field stays but the send
    /// button waits with it.
    private var canSendNow: Bool { radioSnapshot.carriesThisPhone }

    /// The same condition as a sentence, for the alert a blocked send raises.
    private var blockedReason: String? {
        if let composerBlock { return composerBlock.reason }
        if !canSendNow {
            return String(
                localized: "The companion radio is still connecting.",
                comment: "Why a message was not sent: the radio has not finished connecting."
            )
        }
        return nil
    }
}

/// The glass capsule the system puts under a toolbar control, for the controls
/// this header draws itself. Without it they read as inert text and icons
/// rather than as things to tap.
private struct ToolbarPill: ViewModifier {
    @ViewBuilder
    func body(content: Content) -> some View {
        if #available(iOS 26.0, *) {
            content.glassEffect(.regular, in: Capsule())
        } else {
            content.background(.regularMaterial, in: Capsule())
        }
    }
}

private extension View {
    func toolbarPill() -> some View { modifier(ToolbarPill()) }
}

/// A bar that dissolves into the transcript rather than ending in a line.
///
/// Both of a transcript's bars float over the messages, so both have content
/// running underneath them. Given a flat edge that content is visibly chopped
/// in half; fading the bar out lets it pass under the way it does beneath the
/// system's own bars.
struct FadingBar: ViewModifier {
    /// The screen edge the bar is anchored to. The fade runs from there
    /// toward the transcript.
    let edge: VerticalEdge
    /// How far the fade reaches, in points. Fixed rather than a fraction of
    /// the bar: the composer grows with its draft, and a proportional fade
    /// grows with it until it reaches the text and the messages show through.
    let fadeLength: CGFloat

    func body(content: Content) -> some View {
        content.background {
            Rectangle()
                .fill(.bar)
                .mask {
                    VStack(spacing: 0) {
                        if edge == .bottom { fade }
                        Rectangle()
                        if edge == .top { fade }
                    }
                }
                .ignoresSafeArea(edges: edge == .top ? .top : .bottom)
        }
    }

    private var fade: some View {
        LinearGradient(
            colors: [.black, .clear],
            startPoint: edge == .top ? .top : .bottom,
            endPoint: edge == .top ? .bottom : .top
        )
        .frame(height: fadeLength)
    }
}

extension View {
    func fadingBar(edge: VerticalEdge, fadeLength: CGFloat) -> some View {
        modifier(FadingBar(edge: edge, fadeLength: fadeLength))
    }
}

/// The conversation's name as it sits under its avatar, carrying the chevron
/// that says the name leads somewhere.
struct ConversationTitlePill: View {
    let title: String

    var body: some View {
        HStack(spacing: 3) {
            Text(title)
                .font(.headline.weight(.heavy))
                .foregroundStyle(.primary)
                .lineLimit(1)
            // An explicit grey rather than `.secondary`: inside a button the
            // hierarchy collapses to the label's own color, and the chevron
            // comes out as dark as the name beside it.
            Image(systemName: "chevron.right")
                .font(.system(size: 13, weight: .semibold))
                .foregroundStyle(Color(uiColor: .systemGray))
        }
        .padding(.horizontal, 13)
        .padding(.vertical, 5)
        .toolbarPill()
    }
}

/// The Messages back control: a chevron, and a count of what is waiting in the
/// conversations this transcript is covering.
struct UnreadBackButton: View {
    let unreadElsewhere: Int

    @Environment(\.dismiss) private var dismiss

    var body: some View {
        Button {
            dismiss()
        } label: {
            HStack(spacing: 4) {
                Image(systemName: "chevron.backward")
                    .font(.body.weight(.semibold))
                    .foregroundStyle(.primary)
                if unreadElsewhere > 0 {
                    Text(count)
                        .font(.footnote.weight(.semibold))
                        .foregroundStyle(.white)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 1)
                        .background(Color.accentColor, in: Capsule())
                }
            }
            .padding(.horizontal, 11)
            .padding(.vertical, 7)
            .toolbarPill()
        }
        .buttonStyle(.plain)
        .accessibilityLabel(
            unreadElsewhere > 0
                ? "Back, \(unreadElsewhere) unread elsewhere"
                : "Back"
        )
    }

    /// Past a certain size a count stops being read and starts being noise.
    private var count: String {
        unreadElsewhere > 99 ? "99+" : "\(unreadElsewhere)"
    }
}

/// Puts the swipe-from-the-edge pop gesture back.
///
/// Hiding the system back button—which the unread pill requires, since the
/// system one cannot carry it—takes the gesture with it. This re-delegates
/// the navigation controller's own recognizer, and hands the delegate back on
/// the way out so nothing outside this transcript inherits ours.
///
/// Contained whole so it can be deleted the day SwiftUI lets a custom back
/// button keep the gesture on its own.
struct InteractivePopGestureRestorer: UIViewControllerRepresentable {
    func makeCoordinator() -> Coordinator { Coordinator() }

    func makeUIViewController(context: Context) -> UIViewController {
        Controller(coordinator: context.coordinator)
    }

    func updateUIViewController(_ controller: UIViewController, context: Context) {}

    final class Coordinator: NSObject, UIGestureRecognizerDelegate {
        weak var navigation: UINavigationController?

        /// Anything but the root: popping the last controller off leaves the
        /// stack empty and the bar in a state nothing can recover from.
        func gestureRecognizerShouldBegin(_ recognizer: UIGestureRecognizer) -> Bool {
            (navigation?.viewControllers.count ?? 0) > 1
        }
    }

    /// A zero-sized controller, present only to reach the navigation
    /// controller—which exists no earlier than the moment this one is added
    /// to the hierarchy.
    private final class Controller: UIViewController {
        private let coordinator: Coordinator
        private weak var navigation: UINavigationController?
        private weak var previousDelegate: UIGestureRecognizerDelegate?

        init(coordinator: Coordinator) {
            self.coordinator = coordinator
            super.init(nibName: nil, bundle: nil)
            view.isUserInteractionEnabled = false
        }

        @available(*, unavailable)
        required init?(coder: NSCoder) { fatalError("never loaded from a nib") }

        override func didMove(toParent parent: UIViewController?) {
            super.didMove(toParent: parent)
            guard parent != nil else {
                navigation?.interactivePopGestureRecognizer?.delegate = previousDelegate
                navigation = nil
                return
            }
            guard let navigation = navigationController,
                  let recognizer = navigation.interactivePopGestureRecognizer,
                  recognizer.delegate !== coordinator
            else { return }
            self.navigation = navigation
            previousDelegate = recognizer.delegate
            coordinator.navigation = navigation
            recognizer.delegate = coordinator
        }
    }
}

/// A held route whose learned rival is being offered, keyed by its peer.
private struct LearnedPathOffer: Identifiable {
    let peer: PeerSummary
    let route: PeerRoute
    var id: Int64 { peer.id }
}

/// The warning before the first message sent on `EMERGENCY` since launch.
/// Red throughout, so that it reads as no ordinary confirmation.
private struct EmergencyWarningSheet: View {
    /// The group's name, which is never translated.
    private static let groupName = "EMERGENCY"

    /// Whether agreeing sends the draft, rather than going on with
    /// something else the user did.
    var sends = true
    let certify: () -> Void
    let cancel: () -> Void

    var body: some View {
        VStack(spacing: 16) {
            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .font(.system(size: 44, weight: .bold))
                        .accessibilityHidden(true)
                    Text("Emergencies Only", comment: "Title of the warning shown before the first message sent on the EMERGENCY group.")
                        .font(.title.bold())
                        .accessibilityAddTraits(.isHeader)
                    Text(
                        "\(Self.groupName) is only for reporting or responding to genuine emergencies involving potential loss of life or significant imminent property damage.",
                        comment: "The warning before the first message sent on the EMERGENCY group. The placeholder is the group's name, EMERGENCY, which is not translated."
                    )
                    .font(.body.weight(.semibold))
                    Text(
                        "This group is not encrypted and your identity will be made public.",
                        comment: "The warning before the first message sent on the EMERGENCY group: what sending there gives away."
                    )
                    .font(.body.weight(.semibold))
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            VStack(spacing: 12) {
                Button(action: certify) {
                    Group {
                        if sends {
                            Text("Certify and Send", comment: "Button: certify that a message on the EMERGENCY group is about a genuine emergency, and send it.")
                        } else {
                            Text("Certify", comment: "Button: certify that an action on the EMERGENCY group, such as a reaction or a request for a missing message, concerns a genuine emergency, and go on with it.")
                        }
                    }
                        .font(.headline.bold())
                        .foregroundStyle(.red)
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .buttonBorderShape(.capsule)
                .tint(.white)
                .accessibilityIdentifier("emergency-warning-certify")
                Button(action: cancel) {
                    Text("Cancel", comment: "Button: close the EMERGENCY warning without sending.")
                        .font(.body.weight(.semibold))
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderless)
                .accessibilityIdentifier("emergency-warning-cancel")
            }
            .controlSize(.large)
        }
        .foregroundStyle(.white)
        .padding(24)
        .presentationDetents([.medium, .large])
        .presentationDragIndicator(.visible)
        .presentationBackground(Color.red)
    }
}

/// Where a transcript is shown.
enum ConversationThreadPlacement {
    /// Pushed over the conversation list, as on iPhone: a back button, and
    /// the tab bar hidden.
    case pushed
    /// Beside the conversation list where the width is regular.
    case splitDetail
    /// Alone in a window of its own.
    case window
}

/// How a transcript shows who it is with, and the bar that goes with it.
///
/// Pushed, as on iPhone, the peer or group is a sheet over the transcript.
/// Anywhere else it is an inspector beside it, toggled from the bar, and the
/// bar carries the radio: beside the list the transcript is the detail
/// column's root, and alone in a window it is the window's.
private struct ConversationInfoPresentation<Sheet: View, Inspector: View>: ViewModifier {
    let placement: ConversationThreadPlacement
    @Binding var isPresented: Bool
    @ViewBuilder let sheet: () -> Sheet
    @ViewBuilder let inspector: () -> Inspector

    func body(content: Content) -> some View {
        if placement == .pushed {
            content
                .sheet(isPresented: $isPresented, content: sheet)
        } else {
            content
                // The header already names the conversation; the title stays
                // for the window and the app switcher.
                .toolbar(removing: .title)
                .modifier(InspectorOrSheet(isPresented: $isPresented, sheet: sheet, inspector: inspector))
                // Outside the inspector: toolbar items declared inside it do
                // not reach the bar.
                .radioToolbar()
                .toolbar {
                    ToolbarItem(placement: .topBarTrailing) {
                        Button {
                            isPresented.toggle()
                        } label: {
                            Label {
                                Text("Info", comment: "Toolbar button beside a conversation: show or hide the peer or group it is with.")
                            } icon: {
                                Image(systemName: "sidebar.trailing")
                            }
                        }
                    }
                }
        }
    }
}

/// `inspector` beside the content where it fits, and `sheet` over it where
/// it does not; see `EnvironmentValues.inspectorFits`.
struct InspectorOrSheet<Sheet: View, Inspector: View>: ViewModifier {
    @Binding var isPresented: Bool
    @ViewBuilder let sheet: () -> Sheet
    @ViewBuilder let inspector: () -> Inspector
    @Environment(\.inspectorFits) private var fits

    func body(content: Content) -> some View {
        if fits {
            content.inspector(isPresented: $isPresented, content: inspector)
        } else {
            content.sheet(isPresented: $isPresented) {
                sheet().presentationSizing(.form)
            }
        }
    }
}
