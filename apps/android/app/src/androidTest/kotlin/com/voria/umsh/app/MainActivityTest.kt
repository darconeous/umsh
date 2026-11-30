package com.voria.umsh.app

import android.view.KeyEvent
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsFocused
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.isRoot
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onFirst
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.test.performTextInput
import com.voria.umsh.core.MobileAppLifecycle
import com.voria.umsh.services.preferences.OnboardingStep
import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test

class MainActivityTest {
    @get:Rule(order = 0) val fresh = FreshHostRule()

    @get:Rule(order = 1) val compose = createAndroidComposeRule<MainActivity>()

    /** A launch brings a live runtime up, over the test's own files. */
    @Test
    fun launchesTheRuntimeUnderTheTestApplication() = runBlocking<Unit> {
        compose.onNodeWithTag(Tags.APP_ROOT).assertIsDisplayed()
        val ready = withTimeout(30_000) { fresh.host.state.first { it is HostState.Ready } } as HostState.Ready
        assertEquals(CoreKind.Live, ready.runtime.kind)
        withTimeout(30_000) { ready.runtime.lifecycle.first { it is MobileAppLifecycle.Running } }
    }

    /** Compose restores no focus: open search takes it again in a recreated activity. */
    @Test
    fun searchKeepsFocusAcrossRecreation() {
        val ready = runBlocking { withTimeout(30_000) { fresh.host.state.first { it is HostState.Ready } } } as HostState.Ready
        runBlocking { ready.runtime.setOnboarding(OnboardingStep.Done).await() }
        compose.onNodeWithTag(Tags.CONVERSATIONS_SEARCH).performClick()
        compose.onNodeWithTag(Tags.SEARCH_FIELD).assertIsFocused()
        compose.activityRule.scenario.recreate()
        compose.onNodeWithTag(Tags.SEARCH_VIEW).assertIsDisplayed()
        compose.onNodeWithTag(Tags.SEARCH_FIELD).assertIsFocused()
    }

    private fun present(tag: String) = compose.onAllNodesWithTag(tag).fetchSemanticsNodes().isNotEmpty()

    private fun draft(): String = compose.onNodeWithTag(Tags.COMPOSER_FIELD).fetchSemanticsNode()
        .config.getOrNull(SemanticsProperties.EditableText)?.text.orEmpty()

    /**
     * A real recreation (P5g): the screen resized under the activity, as a
     * fold opening does. The open thread and its draft come back beside the
     * list, its row highlighted; then alone again, with Back, once the
     * screen is put back.
     */
    @Test
    fun aResizedScreenKeepsTheThreadAndItsDraft() {
        val ready = runBlocking { withTimeout(30_000) { fresh.host.state.first { it is HostState.Ready } } } as HostState.Ready
        runBlocking { ready.runtime.setOnboarding(OnboardingStep.Done).await() }
        val state = runBlocking { withTimeout(30_000) { ready.runtime.appState.first { it != null && it.conversations.isNotEmpty() } } }
        val address = state!!.conversations.first().address
        compose.waitUntil(30_000) { present(Tags.conversationRow(address)) }
        compose.onNodeWithTag(Tags.conversationRow(address)).performClick()
        compose.onNodeWithTag(Tags.COMPOSER_FIELD).performTextInput("Back in ten")
        val first = activity()
        TabletScreen.use {
            compose.waitUntil(30_000) { activity() !== first && present(Tags.CONVERSATIONS_ROOT) && present(Tags.THREAD) }
            assertEquals("Back in ten", draft())
            val row = compose.onNodeWithTag(Tags.conversationRow(address)).fetchSemanticsNode()
            assertTrue(row.config.getOrNull(SemanticsProperties.Selected) == true)
        }
        compose.waitUntil(30_000) { !present(Tags.CONVERSATIONS_ROOT) && present(Tags.THREAD) }
        compose.onNodeWithTag(Tags.TOP_BAR_BACK).assertIsDisplayed()
        assertEquals("Back in ten", draft())
    }

    /**
     * A window resized in place (P5g review): a size change that keeps the
     * orientation does not recreate the activity, so the thread moves
     * between one pane and two inside one composition. 800 × 1200 dp is
     * one pane beside the rail; 850 × 1200 dp is two. The thread and its
     * draft stay, beside the list and then alone again. Skipped where the
     * screen cannot be overridden that large (api31).
     */
    @Test
    fun aWindowResizedInPlaceKeepsTheActivityTheThreadAndItsDraft() = TestScreen.use("1600x2400", 320, fallback = null) {
        val ready = runBlocking { withTimeout(30_000) { fresh.host.state.first { it is HostState.Ready } } } as HostState.Ready
        runBlocking { ready.runtime.setOnboarding(OnboardingStep.Done).await() }
        val state = runBlocking { withTimeout(30_000) { ready.runtime.appState.first { it != null && it.conversations.isNotEmpty() } } }
        val address = state!!.conversations.first().address
        compose.waitUntil(30_000) { present(Tags.conversationRow(address)) }
        compose.onNodeWithTag(Tags.conversationRow(address)).performClick()
        compose.onNodeWithTag(Tags.COMPOSER_FIELD).performTextInput("Back in ten")
        compose.waitUntil(30_000) { !present(Tags.CONVERSATIONS_ROOT) }
        val first = activity()
        for ((size, twoPanes) in listOf("1700x2400" to true, "1600x2400" to false)) {
            TestScreen.resize(size)
            compose.waitUntil(30_000) { present(Tags.THREAD) && present(Tags.CONVERSATIONS_ROOT) == twoPanes }
            assertTrue("the activity was recreated", activity() === first)
            assertEquals("Back in ten", draft())
        }
        compose.onNodeWithTag(Tags.TOP_BAR_BACK).assertIsDisplayed()
    }

    /** The drag handle (D20) moves the split to its next stop, and a real recreation keeps it there. */
    @Test
    fun theDragHandlesSplitSurvivesRecreation() = TabletScreen.use {
        val ready = runBlocking { withTimeout(30_000) { fresh.host.state.first { it is HostState.Ready } } } as HostState.Ready
        runBlocking { ready.runtime.setOnboarding(OnboardingStep.Done).await() }
        compose.waitUntil(30_000) { present(Tags.PANE_DRAG_HANDLE) && present(Tags.CONVERSATIONS_ROOT) }
        fun listWidth() = compose.onNodeWithTag(Tags.CONVERSATIONS_ROOT).fetchSemanticsNode().boundsInRoot.width
        val root = compose.onAllNodes(isRoot()).onFirst().fetchSemanticsNode().boundsInRoot.width
        val before = listWidth()
        assertTrue("the list starts at its 360 dp stop: $before of $root", before < root / 2)
        // The library's own click, as TalkBack offers it: on to the next stop, half and half.
        compose.onNodeWithTag(Tags.PANE_DRAG_HANDLE).performSemanticsAction(SemanticsActions.OnClick)
        compose.waitUntil(30_000) { listWidth() > before * 1.2f }
        compose.waitForIdle()
        val moved = listWidth()
        val first = activity()
        compose.activityRule.scenario.recreate()
        compose.waitUntil(30_000) { activity() !== first && present(Tags.PANE_DRAG_HANDLE) && present(Tags.CONVERSATIONS_ROOT) }
        compose.waitForIdle()
        assertEquals(moved, listWidth(), 2f)
    }

    /** Esc goes back as Back does (D26): a page pops, and at a root Conversations comes back. */
    @Test
    fun escapeGoesBackAsBackDoes() {
        val ready = runBlocking { withTimeout(30_000) { fresh.host.state.first { it is HostState.Ready } } } as HostState.Ready
        runBlocking { ready.runtime.setOnboarding(OnboardingStep.Done).await() }
        compose.waitUntil(30_000) { present(Tags.NAV_SETTINGS) }
        compose.onAllNodesWithTag(Tags.NAV_SETTINGS)[0].performClick()
        compose.onNodeWithTag(Tags.SETTINGS_YOUR_IDENTITY).performClick()
        compose.onNodeWithTag(Tags.YOUR_IDENTITY).assertIsDisplayed()
        escape()
        compose.onNodeWithTag(Tags.SETTINGS_ROOT).assertIsDisplayed()
        escape()
        compose.onNodeWithTag(Tags.CONVERSATIONS_ROOT).assertIsDisplayed()
    }

    /**
     * New channel in the dialog surface (D22, AO-1) on a tablet: a real
     * recreation brings it back with the typed name, and Esc closes it as
     * Back does.
     */
    @Test
    fun theDialogSurfaceSurvivesRecreationAndEscClosesIt() = TabletScreen.use {
        val ready = runBlocking { withTimeout(30_000) { fresh.host.state.first { it is HostState.Ready } } } as HostState.Ready
        runBlocking { ready.runtime.setOnboarding(OnboardingStep.Done).await() }
        compose.waitUntil(30_000) { present(Tags.NAV_SETTINGS) }
        compose.onAllNodesWithTag(Tags.NAV_SETTINGS)[0].performClick()
        compose.onNodeWithTag(Tags.SETTINGS_CHANNELS).performClick()
        compose.waitUntil(30_000) { present(Tags.CHANNELS_ADD) }
        compose.onNodeWithTag(Tags.CHANNELS_ADD).performClick()
        compose.onNodeWithTag(Tags.CHANNELS_MENU_CREATE).performClick()
        compose.waitUntil(30_000) { present(Tags.DIALOG_SURFACE) && present(Tags.CHANNEL_CREATE_NAME) }
        compose.onNodeWithTag(Tags.CHANNEL_CREATE_NAME).performTextInput("Trail Crew")
        val first = activity()
        compose.activityRule.scenario.recreate()
        compose.waitUntil(30_000) { activity() !== first && present(Tags.DIALOG_SURFACE) && present(Tags.CHANNEL_CREATE_NAME) }
        val name = compose.onNodeWithTag(Tags.CHANNEL_CREATE_NAME).fetchSemanticsNode()
            .config.getOrNull(SemanticsProperties.EditableText)?.text.orEmpty()
        assertEquals("Trail Crew", name)
        escape()
        compose.waitUntil(30_000) { !present(Tags.DIALOG_SURFACE) && present(Tags.CHANNELS) }
    }

    private fun escape() {
        compose.waitForIdle()
        InstrumentationRegistry.getInstrumentation().sendKeyDownUpSync(KeyEvent.KEYCODE_ESCAPE)
        compose.waitForIdle()
    }

    private fun activity(): MainActivity {
        var shown: MainActivity? = null
        compose.activityRule.scenario.onActivity { shown = it }
        return checkNotNull(shown)
    }
}
