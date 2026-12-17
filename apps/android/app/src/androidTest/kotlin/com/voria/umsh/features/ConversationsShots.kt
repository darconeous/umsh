package com.voria.umsh.features

import android.view.inputmethod.InputMethodManager
import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Surface
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.performTextReplacement
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.test.swipeDown
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import com.voria.umsh.app.AppRuntime
import com.voria.umsh.app.FreshHostRule
import com.voria.umsh.app.HostState
import com.voria.umsh.app.LocalAppCoreHost
import com.voria.umsh.app.LocalAppRuntime
import com.voria.umsh.app.ShellState
import com.voria.umsh.app.ShotFixture
import com.voria.umsh.app.ShotRule
import com.voria.umsh.app.Tags
import com.voria.umsh.app.TestWindows
import com.voria.umsh.app.UmshKey
import com.voria.umsh.app.UmshShell
import com.voria.umsh.app.rememberShellState
import com.voria.umsh.core.MobileAppLifecycle
import com.voria.umsh.designsystem.LocalWindowOverride
import com.voria.umsh.designsystem.UmshTheme
import com.voria.umsh.designsystem.rememberDisplayNames
import com.voria.umsh.features.conversations.BubbleLayout
import com.voria.umsh.features.conversations.MessageHandlers
import com.voria.umsh.features.conversations.RequestBubble
import com.voria.umsh.features.conversations.ThreadContext
import com.voria.umsh.features.conversations.TranscriptRowItem
import com.voria.umsh.features.conversations.TranscriptWindow
import com.voria.umsh.models.GroupConversationSummary
import com.voria.umsh.models.GroupKind
import com.voria.umsh.models.MessageActions
import com.voria.umsh.models.MessagePiece
import com.voria.umsh.models.MessagePresentation
import com.voria.umsh.models.PartGap
import com.voria.umsh.models.Presence
import com.voria.umsh.models.Quote
import com.voria.umsh.models.Reaction
import com.voria.umsh.models.ReactionKind
import com.voria.umsh.models.TranscriptRow
import com.voria.umsh.services.radio.StagingRadioConnection
import java.time.Instant
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test

/**
 * Screenshots of `conversation-list.svg` 1, 4, 5, 7 and 8 and
 * `threads.svg` 1, 2 and 4 in the real shell over the staged air, with
 * [ShotFixture]'s names: the long, Arabic, Hebrew and mixed names in the
 * list, and a group thread with a right-to-left message and names. Off
 * unless the run passes `-e shots <suffix>`. Boards 2 and 6 are
 * `AddPeerShots`'; board 3 (Loading) lasts only while launch reads the
 * store, which a test cannot hold. `composer.svg`, `bubbles.svg`
 * and `replies-reactions.svg` (every delivery state, the menu, replies and
 * reactions) are `SendingTest`'s; `threads.svg` 3 (Jump to latest) needs
 * hundreds of staged messages and is `ThreadScreenTest`'s, paused for an
 * outside capture (`-e umsh.pause`). Nothing is sent on EMERGENCY or Public.
 */
class ConversationsShots {
    @get:Rule(order = 0) val shots = ShotRule()

    @get:Rule(order = 1) val fresh = FreshHostRule()

    @get:Rule(order = 2) val compose = createAndroidComposeRule<ComponentActivity>()

    private lateinit var shell: ShellState

    private val air: StagingRadioConnection get() = checkNotNull(fresh.host.stagingRadio.value) { "no staged air" }

    @Before
    fun onlyWhenAsked() = assumeTrue(shots.enabled)

    private fun shot(name: String) = shots.take(name, compose, SETTLE_MS)

    private fun runtime(staging: Boolean): AppRuntime = runBlocking {
        fresh.host.preferences.setFallbackScheme(true)
        fresh.host.ensureRuntime(staging)
        val ready = withTimeout(TIMEOUT) { fresh.host.state.first { it is HostState.Ready } } as HostState.Ready
        val runtime = ready.runtime
        withTimeout(TIMEOUT) { runtime.lifecycle.first { it is MobileAppLifecycle.Running } }
        withTimeout(TIMEOUT) { runtime.appState.first { state -> state?.groupConversations?.isNotEmpty() == true } }
        if (staging) withTimeout(TIMEOUT) { runtime.radio.first { it?.carriesThisPhone == true } }
        runtime
    }

    private fun show(runtime: AppRuntime) {
        compose.setContent {
            UmshTheme(fallbackScheme = true) {
                CompositionLocalProvider(
                    LocalAppRuntime provides runtime,
                    LocalAppCoreHost provides fresh.host,
                    LocalWindowOverride provides shots.pinned(TestWindows.Phone),
                ) {
                    val state = rememberShellState()
                    shell = state
                    UmshShell(state)
                }
            }
        }
        waitFor(Tags.CONVERSATIONS_ROOT)
    }

    private fun present(tag: String) = compose.onAllNodesWithTag(tag, useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty()

    private fun waitFor(tag: String) = compose.waitUntil(TIMEOUT) { present(tag) }

    private fun waitGone(tag: String) = compose.waitUntil(TIMEOUT) { !present(tag) }

    private fun hideKeyboard() = compose.runOnUiThread {
        val view = compose.activity.window.decorView
        view.context.getSystemService(InputMethodManager::class.java).hideSoftInputFromWindow(view.windowToken, 0)
    }

    private fun open(address: String) {
        compose.runOnUiThread { shell.openDetail(UmshKey.Thread(address)) }
        waitFor(Tags.THREAD)
    }

    /** Back to the list; a two-pane window shows both, with no Back. */
    private fun back() {
        if (present(Tags.TOP_BAR_BACK)) compose.onNodeWithTag(Tags.TOP_BAR_BACK).performClick()
        waitFor(Tags.CONVERSATION_LIST)
    }

    /** Boards 1, 4, 5, 7 and 8: the named list, search with results and with none, the swipe held, and its question. */
    @Test
    fun listSearchAndDelete() {
        val runtime = runtime(staging = true)
        val named = ShotFixture(runtime, air).apply()
        show(runtime)
        waitFor(Tags.conversationRow(named.speaker))
        shot("conversation-list-1")

        compose.onNodeWithTag(Tags.CONVERSATIONS_SEARCH).performClick()
        compose.onNodeWithTag(Tags.SEARCH_FIELD).performTextInput(ShotFixture.LONG_LATIN_NAME.take(6))
        // Results are computed off the main thread, which idling does not see.
        compose.waitUntil(TIMEOUT) { !present(Tags.SEARCH_NOTHING) && present(Tags.SEARCH_VIEW) }
        Thread.sleep(SETTLE_MS)
        hideKeyboard()
        shot("conversation-list-4")
        compose.onNodeWithTag(Tags.SEARCH_FIELD).performTextReplacement("zqzqzq")
        waitFor(Tags.SEARCH_NOTHING)
        hideKeyboard()
        shot("conversation-list-5")
        compose.onNodeWithTag(Tags.SEARCH_CLOSE).performClick()
        waitFor(Tags.CONVERSATION_LIST)

        compose.onNodeWithTag(Tags.CONVERSATION_LIST).performScrollToNode(hasTestTag(Tags.conversationRow(named.speaker)))
        val row = compose.onNodeWithTag(Tags.conversationRow(named.speaker), useUnmergedTree = true)
        // Board 7: the finger held a third of the way across, then carried on and lifted.
        // From the end toward the start: right to left, mirrored in RTL.
        val toStart = if (row.fetchSemanticsNode().layoutInfo.layoutDirection == LayoutDirection.Rtl) 1f else -1f
        row.performTouchInput {
            down(if (toStart < 0f) centerRight - Offset(SWIPE_INSET, 0f) else centerLeft + Offset(SWIPE_INSET, 0f))
            repeat(SWIPE_STEPS) { moveBy(Offset(toStart * width * HELD_FRACTION / SWIPE_STEPS, 0f)) }
        }
        waitFor(Tags.SWIPE_REMOVE)
        shot("conversation-list-7")
        row.performTouchInput {
            repeat(SWIPE_STEPS) { moveBy(Offset(toStart * (width * (1 - HELD_FRACTION) - SWIPE_INSET) / SWIPE_STEPS, 0f)) }
            up()
        }
        waitFor(Tags.CONFIRM_DIALOG)
        shot("conversation-list-8")
        compose.onNodeWithTag(Tags.CONFIRM_CANCEL).performClick()
        waitGone(Tags.CONFIRM_DIALOG)
    }

    /**
     * `threads.svg` 1 and 2: the seeded direct thread with a reply quoting
     * mine (the speaking peer's, under its Arabic name, ending in its Arabic
     * message), and the public group's thread under its Hebrew name with the
     * Arabic and long names over their runs. Then the thread with the staged
     * message that came in part.
     */
    @Test
    fun threads() {
        val runtime = runtime(staging = true)
        val named = ShotFixture(runtime, air).apply()
        show(runtime)
        val quoted = runtime.appState.value!!.directConversations.first { conversation ->
            runBlocking { runtime.transcriptNewest(conversation.address, TranscriptWindow.PAGE_SIZE) }.messages.any { message ->
                (message.quote as? Quote.Original)?.isOutbound == true
            }
        }
        open(quoted.address)
        waitFor(Tags.TRANSCRIPT)
        shot("threads-1")
        back()

        open(named.groupConversation)
        waitFor(Tags.TRANSCRIPT)
        shot("threads-2")
        // Further back: the other members' runs.
        compose.onNodeWithTag(Tags.TRANSCRIPT).performTouchInput { swipeDown() }
        shot("threads-2-earlier")
        back()

        val torn = runtime.appState.value!!.directConversations.first { conversation ->
            runBlocking { runtime.transcriptNewest(conversation.address, TranscriptWindow.PAGE_SIZE) }.messages.any { it.pieces.isNotEmpty() }
        }
        open(torn.address)
        waitFor(Tags.TEAR)
        shot("threads-torn")
    }

    /**
     * Messages that came in part, as a thread's rows: a tear at the end, in
     * the middle, at the start and more than once, in each state, then in two
     * scripts and on a request's page, light and dark. The messages are made
     * here: the staged mesh has only the one that [threads] shows.
     */
    @Test
    fun tornMessages() {
        val runtime = runtime(staging = true)
        val state = runtime.appState.value!!
        val direct = state.directConversations.first { it.lastMessage != null }
        val group = state.groupConversations.first { it.group.kind == GroupKind.Public }
        val theirs = runBlocking { runtime.transcriptNewest(group.address, TranscriptWindow.PAGE_SIZE) }.messages
            .first { !it.isOutbound && it.senderNodeHint != null }
            .copy(reactions = emptyList(), quote = null, isStatus = false, isDeleted = false, presence = Presence.Present)
        fun torn(handle: Long, vararg pieces: Any, askable: Boolean = false) = theirs.copy(
            ref = theirs.ref.copy(handle = handle),
            pieces = pieces.map { if (it is PartGap) MessagePiece.Gap(it) else MessagePiece.Text(it as String) },
            actions = MessageActions(react = true, reply = true, requestParts = askable),
        )
        fun heart(handle: Long) = Reaction(
            body = "<3", kind = ReactionKind.Heart, isMine = false, senderAddress = null, senderHint = null,
            ref = theirs.ref.copy(handle = handle), wireId = null, epoch = null, isFailed = false, isForwardSecret = false,
        )
        val quote = Quote.Original(
            isDeleted = false, target = theirs.ref, body = "What time tomorrow?", isOutbound = true,
            senderAddress = null, senderHandle = null, senderNodeHint = null,
        )
        val long = "The spring at mile 6 is running, but filter it. There was a lot of run"
        val scripts = listOf(
            torn(1, "Ok", PartGap.Coming, "then take the ridge trail instead."),
            torn(2, "טוב", PartGap.Missing, "ואז קחו את שביל הרכס במקום."),
            torn(3, "שביל הרכס פתוח", PartGap.Coming, "Ok"),
        )
        val pages = listOf(
            "torn-states" to (
                direct to listOf(
                    torn(1, "Washed out past the second crossing, so take the ridge trail instead. There’s a cairn where the spur spl", PartGap.Coming),
                    torn(2, long, PartGap.Missing, "ast the old mill if you want something cleaner.", askable = true),
                    torn(3, long, PartGap.Missing),
                    torn(4, PartGap.Unavailable, "nd the gate code is 4471. Close it behind you, the goats get out."),
                    torn(5, "Ok", PartGap.Missing, askable = true),
                    torn(6, "Ok", PartGap.Coming, "n"),
                )
                ),
            "torn-more" to (
                direct to listOf(
                    torn(1, "North lot. Bring the ro", PartGap.Missing, "he blue tarp too.", askable = true)
                        .copy(quote = quote, reactions = listOf(heart(20))),
                    torn(2, PartGap.Missing, "he blue tarp too.", PartGap.Unavailable)
                        .copy(quote = quote, reactions = listOf(heart(21))),
                    torn(3, "is heading down to the trailhead with the spare radio and two of the b", PartGap.Missing, askable = true)
                        .copy(isStatus = true),
                    torn(4, "is heading", PartGap.Coming, "with the spare radio").copy(isStatus = true),
                    torn(5, PartGap.Unavailable, "with the spare radio").copy(isStatus = true),
                    torn(6).copy(body = "One message here whole."),
                )
                ),
            "torn-group" to (
                group to listOf(
                    torn(1, PartGap.Unavailable, "nd the gate code is 4471. Close it behind you, the goats get out."),
                    torn(2, "Meet at the north lot at 7. Bring the ro", PartGap.Coming, "he blue tarp, and ask J", PartGap.Coming, "has the spare key.")
                        .copy(quote = quote),
                    torn(3, "Parking’s full, by the w", PartGap.Coming).copy(reactions = listOf(heart(22))),
                    torn(4, "Mine, and in par", PartGap.Missing, "which mine never are.", askable = true).copy(isOutbound = true),
                )
                ),
            "torn-scripts" to (direct to scripts + scripts.map { it.copy(ref = theirs.ref.copy(handle = it.ref.handle + 10), isStatus = true) }),
            "torn-request" to (null to scripts + torn(5, long, PartGap.Missing, askable = true)),
        )
        var dark by mutableStateOf(false)
        var page by mutableStateOf(pages.first().second)
        val none: (Any?) -> Unit = {}
        compose.setContent {
            UmshTheme(darkTheme = dark, fallbackScheme = true) {
                val (conversation, messages) = page
                // No conversation: a request's page, which has bubbles of its own.
                val context = ThreadContext(
                    conversation ?: direct, state.peers.associateBy { it.address }, rememberDisplayNames(), ownName = "", forwardSecret = false,
                )
                val handlers = MessageHandlers(none, none, none, none, { _, _ -> }, none, { _, _ -> })
                Surface(Modifier.fillMaxSize()) {
                    Column(Modifier.safeDrawingPadding().verticalScroll(rememberScrollState())) {
                        messages.forEachIndexed { index, message ->
                            if (conversation == null) {
                                Box(Modifier.padding(horizontal = 12.dp, vertical = 2.dp)) { RequestBubble(message) }
                                return@forEachIndexed
                            }
                            val joined = conversation is GroupConversationSummary && !message.isOutbound
                            val row = TranscriptRow.Message(
                                message,
                                MessagePresentation(isFirstInRun = !joined || index == 0, isLastInRun = !joined || index == 2),
                            )
                            TranscriptRowItem(
                                row, context, BubbleLayout(maxBubbleWidth = 300.dp, memberGutter = 36.dp),
                                lastOutboundKey = null, now = Instant.now(), highlighted = false, handlers = handlers, asking = emptySet(),
                            )
                        }
                    }
                }
            }
        }
        compose.onAllNodesWithTag(Tags.TEAR, useUnmergedTree = true)[0].assertIsDisplayed()
        for (scheme in listOf(false, true)) {
            for ((name, rows) in pages) {
                compose.runOnUiThread {
                    dark = scheme
                    page = rows
                }
                shots.take(if (scheme) "$name-dark" else name, compose, SETTLE_MS, tree = !scheme)
            }
        }
    }

    /** The staged request's page, which reads it. */
    @Test
    fun requestThread() {
        val runtime = runtime(staging = true)
        show(runtime)
        val request = runtime.appState.value!!.requests.first { it.unreadCount > 0 }
        compose.runOnUiThread { shell.openDetail(UmshKey.RequestThread(request.address)) }
        waitFor(Tags.REQUEST_THREAD)
        compose.waitUntil(TIMEOUT) {
            compose.onAllNodesWithText(request.lastMessage!!.body, substring = true).fetchSemanticsNodes().isNotEmpty()
        }
        compose.waitUntil(TIMEOUT) { runtime.appState.value!!.requests.single { it.address == request.address }.unreadCount == 0L }
        shot("request-thread")
    }

    /** `threads.svg` 4: Public's empty thread. */
    @Test
    fun emptyThread() {
        val runtime = runtime(staging = false)
        show(runtime)
        val public = runtime.appState.value!!.groupConversations.single()
        open(public.address)
        waitFor(Tags.THREAD_EMPTY)
        hideKeyboard()
        shot("threads-4")
    }

    private companion object {
        const val TIMEOUT = 30_000L
        const val SETTLE_MS = 1_000L
        const val SWIPE_INSET = 8f
        const val SWIPE_STEPS = 10
        const val HELD_FRACTION = 0.33f
    }
}
