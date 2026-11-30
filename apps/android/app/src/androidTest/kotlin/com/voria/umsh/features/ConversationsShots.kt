package com.voria.umsh.features

import android.view.inputmethod.InputMethodManager
import androidx.activity.ComponentActivity
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.performTextReplacement
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.test.swipeDown
import androidx.compose.ui.unit.LayoutDirection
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
import com.voria.umsh.features.conversations.TranscriptWindow
import com.voria.umsh.models.Quote
import com.voria.umsh.services.radio.StagingRadioConnection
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
 * list, and a channel thread with a right-to-left message and names. Off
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
        withTimeout(TIMEOUT) { runtime.appState.first { state -> state?.channelConversations?.isNotEmpty() == true } }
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
     * message), and the named channel's thread under its Hebrew name with the
     * Arabic and long names over their runs.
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

        open(named.channelConversation)
        waitFor(Tags.TRANSCRIPT)
        shot("threads-2")
        // Further back: the other members' runs.
        compose.onNodeWithTag(Tags.TRANSCRIPT).performTouchInput { swipeDown() }
        shot("threads-2-earlier")
    }

    /** `threads.svg` 4: Public's empty thread. */
    @Test
    fun emptyThread() {
        val runtime = runtime(staging = false)
        show(runtime)
        val public = runtime.appState.value!!.channelConversations.single()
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
