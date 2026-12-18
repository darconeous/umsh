import Foundation
import Intents
import os
import UIKit
@preconcurrency import UserNotifications

/// Local notifications for inbound chat messages.
///
/// Notifications are posted only after a message has reached durable
/// storage (the caller invokes `postInboundMessage` from the chat-apply
/// pipeline, after persistence succeeds). Suppression for the currently
/// visible conversation happens at presentation time via the
/// `UNUserNotificationCenterDelegate`, so a message that arrives while its
/// transcript is open in the foreground shows nothing, while the same
/// message with the app backgrounded banners normally.
final class ChatNotificationService: NSObject, UNUserNotificationCenterDelegate, @unchecked Sendable {
    /// One instance for the process, matching the one delegate slot on
    /// `UNUserNotificationCenter`. The root view is a value SwiftUI rebuilds
    /// freely; constructing a service per rebuild handed the delegate to a
    /// fresh instance that had never been told which transcript is open, so
    /// the visible conversation bannered itself.
    static let shared = ChatNotificationService()

    private static let logger = Logger(subsystem: "com.voria.umsh.ios", category: "Notifications")
    private static let conversationAddressKey = "umsh.conversationAddress"
    /// Marks a notification that must banner even while the conversation it
    /// threads with is on screen. See `postNotice`.
    private static let alwaysPresentKey = "umsh.alwaysPresent"
    /// Marks a notification whose subject is a node rather than what was
    /// said in its transcript. A tap on one is about the node. See
    /// `postPeerHeard`.
    private static let peerAddressKey = "umsh.peerAddress"
    /// Marks the one notification about message requests. See
    /// `postMessageRequests`.
    private static let requestsKey = "umsh.requests"
    private static let messageCategoryIdentifier = "umsh.chat.message"
    private static let replyActionIdentifier = "umsh.chat.reply"

    /// What a tapped notification asks the interface to show.
    enum Destination: Equatable, Sendable {
        /// The transcript with this peer or group, by conversation address.
        case conversation(String)
        /// This node, by canonical address. Where that lands is the
        /// interface's call: nothing about the node need have been said.
        case peer(String)
        /// The message requests.
        case requests
    }

    /// The conversations on screen, by address, each with how many
    /// transcripts show it. Read from the delegate callbacks; written by the
    /// UI on navigation. Counted rather than a single address because an
    /// iPad shows a transcript in every window that has one open, and two
    /// windows may show the same conversation.
    private let visibleConversations = OSAllocatedUnfairLock<[String: Int]>(initialState: [:])

    /// The live subscriber's continuation, if any, and the destination a
    /// tap asked for while there was none. See `navigationRequests()`.
    private let tapState = OSAllocatedUnfairLock<TapState>(initialState: TapState())

    private struct TapState {
        /// Every window's subscription, oldest first, with the scene session
        /// it navigates.
        var subscribers: [(id: UUID, sceneID: String, continuation: AsyncStream<Destination>.Continuation)] = []
        var pending: Destination?
    }

    private let authorizationRequested = OSAllocatedUnfairLock(initialState: false)

    /// Who sends a reply typed into a notification, and any replies typed
    /// before anyone was installed to send them. The handler is the runtime's,
    /// installed by `start()` and removed by `stop()`; a reply that races a
    /// DEBUG runtime swap waits here instead of vanishing.
    private let replyState = OSAllocatedUnfairLock<ReplyState>(initialState: ReplyState())

    private struct ReplyState {
        var handler: (@Sendable (String, String) async -> Bool)?
        var pending: [(conversationAddress: String, text: String)] = []
    }

    private override init() {
        super.init()
        UNUserNotificationCenter.current().delegate = self
        // Chat notifications carry an inline text-input Reply. Registering
        // the category is also what makes the mirrored notification on a
        // paired Apple Watch answerable by dictation or scribble.
        let reply = UNTextInputNotificationAction(
            identifier: Self.replyActionIdentifier,
            title: String(
                localized: "Reply",
                comment: "Notification action that answers a message. A verb."
            ),
            options: [],
            textInputButtonTitle: String(
                localized: "Send",
                comment: "Button that sends a reply typed into a notification. A verb."
            ),
            textInputPlaceholder: String(
                localized: "Message",
                comment: "Placeholder in the reply field of a notification. A noun."
            )
        )
        UNUserNotificationCenter.current().setNotificationCategories([
            UNNotificationCategory(
                identifier: Self.messageCategoryIdentifier,
                actions: [reply],
                intentIdentifiers: [],
                options: []
            )
        ])
        // A transcript left open while the app was backgrounded banners its
        // arrivals (correctly—nobody was looking), but coming back through
        // the app icon re-reveals it without an appearance event. Foreground
        // entry is that missing moment: whatever is visible is now seen.
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(applicationWillEnterForeground),
            name: UIApplication.willEnterForegroundNotification,
            object: nil
        )
    }

    @objc private func applicationWillEnterForeground() {
        for visible in visibleConversations.withLock({ Array($0.keys) }) {
            removeDeliveredNotifications(conversationAddress: visible)
        }
    }

    /// Where tapped notifications ask to go. The UI consumes this stream and
    /// navigates. Each window with the tabs subscribes, naming its scene
    /// session; a tap goes to the window the system brings forward for it,
    /// or, where that one has no tabs, to the newest that does.
    ///
    /// A tap that arrives before anyone is subscribed is held rather than
    /// dropped. Tapping a notification is exactly what launches a terminated
    /// app, and this delegate is answering while the interface it routes
    /// through is still being built.
    func navigationRequests(sceneID: String) -> AsyncStream<Destination> {
        AsyncStream(bufferingPolicy: .bufferingNewest(1)) { continuation in
            let id = UUID()
            continuation.onTermination = { [tapState] _ in
                tapState.withLock { state in
                    state.subscribers.removeAll { $0.id == id }
                }
            }
            tapState.withLock { state in
                state.subscribers.append((id, sceneID, continuation))
                if let pending = state.pending {
                    state.pending = nil
                    continuation.yield(pending)
                }
            }
        }
    }

    /// Hands a tap to the window the system brought forward for it. Where
    /// that window has no tabs—a conversation window—the newest window that
    /// does takes the tap and is brought forward in its place.
    @MainActor
    private func deliver(_ destination: Destination, toScene targetID: String?) {
        let elsewhere: String? = tapState.withLock { state in
            if let target = state.subscribers.last(where: { $0.sceneID == targetID }) {
                target.continuation.yield(destination)
                return nil
            }
            guard let newest = state.subscribers.last else {
                state.pending = destination
                return nil
            }
            newest.continuation.yield(destination)
            return targetID == nil ? nil : newest.sceneID
        }
        if let elsewhere,
           let session = UIApplication.shared.openSessions.first(where: { $0.persistentIdentifier == elsewhere }) {
            UIApplication.shared.requestSceneSessionActivation(session, userActivity: nil, options: nil)
        }
    }

    /// A transcript of this conversation came on screen.
    func showVisibleConversation(conversationAddress: String) {
        visibleConversations.withLock { $0[conversationAddress, default: 0] += 1 }
        // Opening the transcript is also the moment its delivered
        // notifications go stale: everything they announce is now on screen,
        // and they should not linger in Notification Center as unread bait.
        removeDeliveredNotifications(conversationAddress: conversationAddress)
    }

    /// Withdraw delivered notifications for a conversation the user is now
    /// reading. Identifiers are random, so membership is decided by the
    /// conversation address each notification carries in its `userInfo`.
    private func removeDeliveredNotifications(conversationAddress: String) {
        let center = UNUserNotificationCenter.current()
        center.getDeliveredNotifications { delivered in
            let stale = delivered
                .filter {
                    $0.request.content.userInfo[Self.conversationAddressKey] as? String
                        == conversationAddress
                }
                .map(\.request.identifier)
            if !stale.isEmpty {
                center.removeDeliveredNotifications(withIdentifiers: stale)
            }
        }
    }

    /// Withdraw every notification this app has delivered.
    ///
    /// Notification Center is outside the app container, so its contents
    /// outlive an erasure that everything else respects: a message from a
    /// conversation that no longer exists would otherwise still be sitting
    /// on the lock screen, quoting it.
    func withdrawAllDelivered() {
        UNUserNotificationCenter.current().removeAllDeliveredNotifications()
    }

    /// A transcript of this conversation went off screen. Counted, so the
    /// order of one transcript's disappearance and another's appearance
    /// does not matter: switching between two transcripts of one
    /// conversation leaves it visible.
    func hideVisibleConversation(conversationAddress: String) {
        visibleConversations.withLock { visible in
            guard let count = visible[conversationAddress] else { return }
            visible[conversationAddress] = count > 1 ? count - 1 : nil
        }
    }

    /// Install who sends notification replies, and drain any typed while no
    /// one could. The handler returns whether the reply was delivered; the
    /// caller keeps the process alive around it.
    func installReplyHandler(_ handler: @escaping @Sendable (String, String) async -> Bool) {
        let held = replyState.withLock { state in
            state.handler = handler
            defer { state.pending.removeAll() }
            return state.pending
        }
        for reply in held {
            Task { _ = await handler(reply.conversationAddress, reply.text) }
        }
    }

    func clearReplyHandler() {
        replyState.withLock { $0.handler = nil }
    }

    /// Ask for notification permission the first time a radio attaches—
    /// the first moment a notification has concrete meaning. The system
    /// remembers the user's answer; a denied state is never re-prompted.
    func requestAuthorizationIfNeeded() {
        let alreadyRequested = authorizationRequested.withLock { requested in
            defer { requested = true }
            return requested
        }
        guard !alreadyRequested else { return }
        UNUserNotificationCenter.current().requestAuthorization(
            options: [.alert, .sound]
        ) { _, error in
            if let error {
                Self.logger.error(
                    "Notification authorization failed: \(error.localizedDescription, privacy: .public)"
                )
            }
        }
    }

    /// Post a notification for a durably persisted inbound message.
    ///
    /// `sender` names who sent it within a group conversation, where the
    /// title is the group and the body alone would not say who is talking.
    /// A direct message needs no sender: the title already is one. The
    /// identity parameters feed the communication styling—the sender's
    /// avatar and chat grouping—and the title/subtitle stay behind them as
    /// the fallback for anywhere that styling does not reach.
    ///
    /// `group` is what makes this a group message: it names the room, and
    /// its badge becomes the icon, so the notification says where as well as
    /// who.
    ///
    /// `offersReply` false posts it with no actions, so it can only be
    /// opened. A reply from a notification would skip the EMERGENCY warning,
    /// which is shown only in the app, and the app may be relaunched to send
    /// it without the agreement it had when the notification was posted.
    func postInboundMessage(
        conversationAddress: String,
        displayName: String,
        sender: String?,
        senderAddress: String?,
        senderHint: MeshNodeHint?,
        group: AvatarStyle?,
        offersReply: Bool,
        body: String
    ) {
        let content = UNMutableNotificationContent()
        content.title = displayName
        if let sender {
            content.subtitle = sender
        }
        content.body = body
        content.sound = .default
        content.threadIdentifier = conversationAddress
        if offersReply {
            content.categoryIdentifier = Self.messageCategoryIdentifier
        }
        content.userInfo = [Self.conversationAddressKey: conversationAddress]
        let styled = communicationContent(
            from: content,
            conversationAddress: conversationAddress,
            displayName: displayName,
            sender: sender,
            senderAddress: senderAddress,
            senderHint: senderHint,
            group: group,
            body: body
        )
        let request = UNNotificationRequest(
            identifier: UUID().uuidString,
            content: styled,
            trigger: nil
        )
        UNUserNotificationCenter.current().add(request) { error in
            if let error {
                Self.logger.error(
                    "Could not post message notification: \(error.localizedDescription, privacy: .public)"
                )
            }
        }
    }

    /// Say that several messages arrived in one conversation at once,
    /// instead of saying it several times.
    ///
    /// This is what a drained offline queue looks like: a radio that held a
    /// conversation's traffic for an hour hands it over all at once, and
    /// sixteen banners for one conversation are worse than useless. No
    /// message body is quoted—with more than one there is no single
    /// message this is about, and quoting the last would misrepresent the
    /// rest.
    func postInboundMessageSummary(
        conversationAddress: String,
        displayName: String,
        count: Int
    ) {
        postNotice(
            conversationAddress: conversationAddress,
            title: displayName,
            body: String(
                localized: "\(count) new messages",
                comment: "Notification body for several messages that arrived in one conversation at once. Has plural variants."
            )
        )
    }

    /// Tell the user a notification reply did not go out.
    ///
    /// Failed sends are never silently queued; from a notification or a
    /// watch there is no transcript on screen to say so, so this is where
    /// the failure surfaces. Tapping it opens the transcript, where the
    /// reply waits in the draft when `savedAsDraft` says it was kept there.
    func postReplyFailure(conversationAddress: String, displayName: String, savedAsDraft: Bool) {
        postNotice(
            conversationAddress: conversationAddress,
            title: displayName,
            body: savedAsDraft
                ? String(
                    localized: "Your reply couldn't be sent. It's saved as a draft.",
                    comment: "Notification body: a reply typed into a notification did not go out."
                )
                : String(
                    localized: "Your reply couldn't be sent.",
                    comment: "Notification body: a reply typed into a notification did not go out, and was not kept as a draft."
                )
        )
    }

    /// Tell the user delivery gave up on a message: it did not arrive
    /// (`undelivered`), or it went out and no acknowledgment came back.
    ///
    /// The transcript marks it failed either way; this is for when nobody is
    /// looking at the transcript, which over a mesh is most of the time.
    /// `quotedBody` names the message rather than repeating it, so the
    /// notice cannot be misread as the message itself having arrived.
    func postDeliveryFailure(
        conversationAddress: String,
        displayName: String,
        quotedBody: String,
        undelivered: Bool
    ) {
        postNotice(
            conversationAddress: conversationAddress,
            title: undelivered
                ? String(
                    localized: "Unable to deliver message to \(displayName)",
                    comment: "Notification title: a message of ours did not reach this peer or group."
                )
                : String(
                    localized: "Message to \(displayName) unconfirmed",
                    comment: "Notification title: a message of ours went out, but no acknowledgment came back."
                ),
            body: quotedBody
        )
    }

    /// Tell the user a node they were watching for has turned up.
    ///
    /// The watch is one-shot and has already been disarmed by the time this
    /// runs, so this notice is the whole of what the user asked for—which
    /// is why it presents even with that node's transcript open. Nothing has
    /// necessarily been said: what was heard may be a beacon, an
    /// advertisement, or an ack, and none of those appear in a transcript.
    /// The tap is about the node, not a transcript—it may be a repeater
    /// with nothing to say—so it asks for the peer and leaves the interface
    /// to decide what page that is.
    func postPeerHeard(peerAddress: String, displayName: String) {
        postNotice(
            conversationAddress: peerAddress,
            title: String(
                localized: "\(displayName) is on the air",
                comment: "Notification title: a node the user asked to watch for was just heard. The placeholder is its name."
            ),
            body: String(
                localized: "You asked to be told the next time this node was heard.",
                comment: "Notification body under the title saying a watched node is on the air."
            ),
            alwaysPresent: true,
            aboutPeer: true
        )
    }

    /// Say that someone the user has not accepted sent a message.
    ///
    /// Nothing they wrote and no name they gave is shown: a request is from
    /// a key anyone can mint, and its words are not the user's to be shown
    /// unasked. One notification, replaced rather than added to, and
    /// passive, so a stream of new keys cannot light the screen. The core
    /// raises this at most once in ten minutes.
    func postMessageRequests(count: Int) {
        let content = UNMutableNotificationContent()
        content.title = String(
            localized: "\(count) message requests",
            comment: "Notification title: people the user has not accepted sent messages. Has plural variants; the singular reads \"New message request\"."
        )
        content.threadIdentifier = Self.requestsKey
        content.interruptionLevel = .passive
        content.userInfo = [Self.requestsKey: true]
        let request = UNNotificationRequest(
            identifier: Self.requestsKey,
            content: content,
            trigger: nil
        )
        UNUserNotificationCenter.current().add(request) { error in
            if let error {
                Self.logger.error(
                    "Could not post requests notice: \(error.localizedDescription, privacy: .public)"
                )
            }
        }
    }

    /// A notice about something other than a message, deliberately unlike
    /// one.
    ///
    /// No communication styling: nothing here was said by a person, and
    /// dressing it as a message would put a face and a name on the app's own
    /// account of events. No reply action either—answering a failure notice
    /// with more undeliverable text helps nobody. It threads with the
    /// conversation it concerns, so it groups where it belongs and a tap
    /// opens the transcript.
    ///
    /// `alwaysPresent` overrides the visible-transcript suppression, for a
    /// notice whose subject is not the transcript's contents. `aboutPeer`
    /// makes a tap ask for the node rather than its transcript; the notice
    /// still threads with the conversation, so it is withdrawn with the rest
    /// when that transcript is opened.
    private func postNotice(
        conversationAddress: String,
        title: String,
        body: String,
        alwaysPresent: Bool = false,
        aboutPeer: Bool = false
    ) {
        let content = UNMutableNotificationContent()
        content.title = title
        content.body = body
        content.sound = .default
        content.threadIdentifier = conversationAddress
        content.userInfo = [
            Self.conversationAddressKey: conversationAddress,
            Self.alwaysPresentKey: alwaysPresent,
        ]
        if aboutPeer {
            content.userInfo[Self.peerAddressKey] = conversationAddress
        }
        let request = UNNotificationRequest(
            identifier: UUID().uuidString,
            content: content,
            trigger: nil
        )
        UNUserNotificationCenter.current().add(request) { error in
            if let error {
                Self.logger.error(
                    "Could not post notice: \(error.localizedDescription, privacy: .public)"
                )
            }
        }
    }

    /// Restyle a chat notification as a communication notification: the
    /// sender's avatar as the icon, messages grouped as a conversation.
    /// Requires the communication-notifications entitlement; without it (or
    /// on any styling failure) the plain content stands.
    private func communicationContent(
        from content: UNMutableNotificationContent,
        conversationAddress: String,
        displayName: String,
        sender: String?,
        senderAddress: String?,
        senderHint: MeshNodeHint?,
        group: AvatarStyle?,
        body: String
    ) -> UNNotificationContent {
        let handle = senderAddress ?? conversationAddress
        // A group message shows the room it came from, not the face that
        // spoke: the speaker is already the title, and the group is the
        // one thing the phone's banner otherwise never says.
        let image: INImage?
        if let group {
            image = avatarImage(group, design: .rounded)
        } else {
            image = senderHint.flatMap { avatarImage(.peer(hint: $0), design: .monospaced) }
        }
        let person = INPerson(
            personHandle: INPersonHandle(value: handle, type: .unknown),
            nameComponents: nil,
            displayName: sender ?? displayName,
            image: image,
            contactIdentifier: nil,
            customIdentifier: handle
        )
        let intent = INSendMessageIntent(
            recipients: group == nil ? nil : [Self.mePerson()],
            outgoingMessageType: .outgoingMessageText,
            content: body,
            speakableGroupName: group == nil
                ? nil
                : INSpeakableString(spokenPhrase: displayName),
            conversationIdentifier: conversationAddress,
            serviceName: nil,
            sender: person,
            attachments: nil
        )
        let interaction = INInteraction(intent: intent, response: nil)
        interaction.direction = .incoming
        interaction.donate(completion: nil)
        do {
            let styled = try content.updating(from: intent)
            // Styling titles the notification with whoever is speaking, which
            // is right, but it leaves the subtitle alone—and the subtitle
            // was carrying the speaker's name as the unstyled fallback. Left
            // as-is, a group message names the sender twice and the group
            // not at all. The room belongs on that second line.
            guard group != nil,
                  let mutable = styled.mutableCopy() as? UNMutableNotificationContent
            else { return styled }
            mutable.subtitle = displayName
            return mutable
        } catch {
            Self.logger.error(
                "Communication styling failed: \(error.localizedDescription, privacy: .public)"
            )
            return content
        }
    }

    /// The local user, as the nominal recipient a group intent requires.
    /// Nothing about this phone's identity belongs in it: the intent is
    /// styling, not a message. Built per call—`INPerson` is not Sendable,
    /// so it cannot sit in a shared static.
    private static func mePerson() -> INPerson {
        INPerson(
            personHandle: INPersonHandle(value: "me", type: .unknown),
            nameComponents: nil,
            displayName: nil,
            image: nil,
            contactIdentifier: nil,
            customIdentifier: nil,
            isMe: true
        )
    }

    /// One avatar, drawn the way the app draws it, in UIKit strokes—
    /// notification content cannot host a SwiftUI view.
    ///
    /// Always a circle, including for a group, whose badge is a rounded
    /// square everywhere else in the app. The system masks this image to a
    /// circle regardless, so drawing one is the difference between a shape
    /// that was meant and a square with its corners cut off.
    private func avatarImage(
        _ style: AvatarStyle,
        design: UIFontDescriptor.SystemDesign
    ) -> INImage? {
        let diameter: CGFloat = 96
        let format = UIGraphicsImageRendererFormat()
        format.scale = 2
        let renderer = UIGraphicsImageRenderer(
            size: CGSize(width: diameter, height: diameter),
            format: format
        )
        let frame = CGRect(x: 0, y: 0, width: diameter, height: diameter)
        let image = renderer.image { context in
            style.fill.setFill()
            context.cgContext.fillEllipse(in: frame)
            draw(style, in: frame, design: design)
        }
        guard let data = image.pngData() else { return nil }
        return INImage(imageData: data)
    }

    /// Stack an avatar's glyph lines in its box, centered as a group.
    private func draw(
        _ style: AvatarStyle,
        in frame: CGRect,
        design: UIFontDescriptor.SystemDesign
    ) {
        let lines = style.lines.filter { !$0.isEmpty }
        guard !lines.isEmpty else { return }
        let size = frame.width
        let base = UIFont.systemFont(ofSize: size * style.fontRatio, weight: .semibold)
        let font = base.fontDescriptor.withDesign(design).map {
            UIFont(descriptor: $0, size: size * style.fontRatio)
        } ?? base
        let paragraph = NSMutableParagraphStyle()
        paragraph.alignment = .center
        let attributes: [NSAttributedString.Key: Any] = [
            .font: font,
            .foregroundColor: style.text,
            .paragraphStyle: paragraph,
        ]
        let spacing = size * style.lineSpacingRatio
        let totalHeight = font.lineHeight * CGFloat(lines.count)
            + spacing * CGFloat(lines.count - 1)
        var y = frame.minY + (frame.height - totalHeight) / 2
        for line in lines {
            (line as NSString).draw(
                in: CGRect(x: frame.minX, y: y, width: size, height: font.lineHeight),
                withAttributes: attributes
            )
            y += font.lineHeight + spacing
        }
    }

    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        let userInfo = notification.request.content.userInfo
        let conversationAddress = userInfo[Self.conversationAddressKey] as? String
        let alwaysPresent = userInfo[Self.alwaysPresentKey] as? Bool ?? false
        let isVisible = conversationAddress.map { address in
            visibleConversations.withLock { $0[address] != nil }
        } ?? false
        if !alwaysPresent, isVisible {
            // The transcript is on screen; the message is already visible.
            completionHandler([])
        } else {
            completionHandler([.banner, .sound])
        }
    }

    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse,
        withCompletionHandler completionHandler: @escaping () -> Void
    ) {
        let userInfo = response.notification.request.content.userInfo
        let conversationAddress = userInfo[Self.conversationAddressKey] as? String
        // An inline reply—typed on the notification, or dictated on a
        // paired watch. The app may have just been launched for exactly
        // this, with no scene; the send runs under a background assertion
        // and the system callback is answered only once it settles.
        if response.actionIdentifier == Self.replyActionIdentifier,
           let textResponse = response as? UNTextInputNotificationResponse,
           let conversationAddress {
            let text = textResponse.userText.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !text.isEmpty else {
                completionHandler()
                return
            }
            let handler = replyState.withLock { state in
                if state.handler == nil {
                    state.pending.append((conversationAddress, text))
                }
                return state.handler
            }
            guard let handler else {
                // Held for the next installReplyHandler; the system callback
                // cannot wait for it.
                completionHandler()
                return
            }
            // The completion is safe to carry to the main actor—the system
            // wants it called once, from anywhere—but it is not marked
            // Sendable, so say so explicitly.
            nonisolated(unsafe) let completion = completionHandler
            Task { @MainActor in
                let assertion = UIApplication.shared.beginBackgroundTask(withName: "umsh.chat.reply")
                _ = await handler(conversationAddress, text)
                completion()
                if assertion != .invalid {
                    UIApplication.shared.endBackgroundTask(assertion)
                }
            }
            return
        }
        let destination: Destination? = if userInfo[Self.requestsKey] as? Bool == true {
            .requests
        } else if let peerAddress = userInfo[Self.peerAddressKey] as? String {
            .peer(peerAddress)
        } else if let conversationAddress {
            .conversation(conversationAddress)
        } else {
            nil
        }
        if let destination {
            nonisolated(unsafe) let response = response
            Task { @MainActor in
                deliver(destination, toScene: response.targetScene?.session.persistentIdentifier)
            }
        }
        completionHandler()
    }
}
