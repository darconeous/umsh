package com.voria.umsh.app

import android.view.KeyEvent
import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.requiredHeight
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.hasAnyAncestor
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.assert
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.assertIsNotDisplayed
import androidx.compose.ui.test.assertIsSelected
import androidx.compose.ui.test.junit4.StateRestorationTester
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.test.swipeDown
import androidx.test.platform.app.InstrumentationRegistry
import com.voria.umsh.R
import com.voria.umsh.core.MobileAppLifecycle
import com.voria.umsh.core.UlcpManageCategory
import com.voria.umsh.features.remotemanagement.ManageTarget
import com.voria.umsh.designsystem.UmshTheme
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import androidx.compose.material3.adaptive.WindowAdaptiveInfo
import com.voria.umsh.designsystem.LocalWindowOverride

/** The shell (`navigation.svg`): destinations, back stacks, Back, the bar, the badge and the banner slot. */
class ShellTest {
    @get:Rule(order = 0) val fresh = FreshHostRule()

    @get:Rule(order = 1) val compose = createAndroidComposeRule<ComponentActivity>()

    private lateinit var shell: ShellState

    private fun runtime(staging: Boolean = false): AppRuntime = runBlocking {
        fresh.host.ensureRuntime(staging)
        val ready = withTimeout(TIMEOUT) { fresh.host.state.first { it is HostState.Ready } } as HostState.Ready
        withTimeout(TIMEOUT) { ready.runtime.lifecycle.first { it is MobileAppLifecycle.Running } }
        withTimeout(TIMEOUT) { ready.runtime.appState.first { it != null } }
        ready.runtime
    }

    /** [height], when given, holds the shell to it whatever the display; the layout class still follows the window. */
    private fun showShell(
        runtime: AppRuntime,
        restoration: StateRestorationTester? = null,
        height: Dp? = null,
        window: WindowAdaptiveInfo = TestWindows.Phone,
        /** A window the test changes while the shell stays composed; [window] is ignored when given. */
        switchable: SwitchableWindow? = null,
        /** Arranges the stacks before the shell first composes, as a restore would. */
        before: (ShellState) -> Unit = {},
    ) {
        val content: @Composable () -> Unit = {
            UmshTheme(fallbackScheme = true) {
                CompositionLocalProvider(
                    LocalAppRuntime provides runtime,
                    LocalAppCoreHost provides fresh.host,
                    LocalWindowOverride provides (switchable?.current ?: window),
                ) {
                    val state = rememberShellState()
                    androidx.compose.runtime.remember(state) {
                        before(state)
                        true
                    }
                    shell = state
                    Box(if (height != null) Modifier.requiredHeight(height) else Modifier) {
                        UmshShell(state)
                    }
                }
            }
        }
        if (restoration != null) restoration.setContent(content) else compose.setContent(content)
    }

    /** The system Back key, as a person presses it. */
    private fun back() {
        compose.waitForIdle()
        InstrumentationRegistry.getInstrumentation().sendKeyDownUpSync(KeyEvent.KEYCODE_BACK)
        compose.waitForIdle()
    }

    @Test
    fun startsAtConversationsWithFourDestinations() {
        showShell(runtime())
        compose.onNodeWithTag(Tags.CONVERSATIONS_ROOT).assertIsDisplayed()
        compose.onNodeWithTag(Tags.NAV_CONVERSATIONS).assertIsSelected()
        for (tag in listOf(Tags.NAV_PEERS, Tags.NAV_MAP, Tags.NAV_SETTINGS)) {
            compose.onNodeWithTag(tag).assertIsDisplayed()
        }
        // On a phone the radio control ends the top app bar; there is no rail.
        compose.onNodeWithTag(Tags.RADIO_CONTROL).assertIsDisplayed()
        compose.onNodeWithTag(Tags.RAIL_HEADER).assertDoesNotExist()
    }

    @Test
    fun switchingDestinationsKeepsEachStack() {
        showShell(runtime())
        compose.onNodeWithTag(Tags.NAV_SETTINGS).performClick()
        compose.onNodeWithTag(Tags.SETTINGS_YOUR_IDENTITY).performClick()
        compose.onNodeWithTag(Tags.YOUR_IDENTITY).assertIsDisplayed()
        // A pushed page keeps the bar.
        compose.onNodeWithTag(Tags.NAV_PEERS).assertIsDisplayed().performClick()
        compose.onNodeWithTag(Tags.PEERS_ROOT).assertIsDisplayed()
        compose.onNodeWithTag(Tags.NAV_SETTINGS).performClick()
        compose.onNodeWithTag(Tags.YOUR_IDENTITY).assertIsDisplayed()
        assertEquals(listOf(UmshKey.SettingsRoot, UmshKey.YourIdentity), shell.stacks.getValue(Destination.Settings).toList())
    }

    @Test
    fun reselectingPopsToTheRoot() {
        showShell(runtime())
        compose.onNodeWithTag(Tags.NAV_SETTINGS).performClick()
        compose.onNodeWithTag(Tags.SETTINGS_YOUR_IDENTITY).performClick()
        compose.onNodeWithTag(Tags.YOUR_IDENTITY).assertIsDisplayed()
        compose.onNodeWithTag(Tags.NAV_SETTINGS).performClick()
        compose.onNodeWithTag(Tags.SETTINGS_ROOT).assertIsDisplayed()
        compose.onNodeWithTag(Tags.YOUR_IDENTITY).assertDoesNotExist()
        // A reselect that pops does not also scroll; only one at the root does.
        assertEquals(0, shell.reselectCount(Destination.Settings))
        compose.onNodeWithTag(Tags.NAV_SETTINGS).performClick()
        compose.runOnIdle { assertEquals(1, shell.reselectCount(Destination.Settings)) }
    }

    /**
     * Reselect scrolls the root up once: the root coming back from a pushed
     * page keeps where it was scrolled to, and a reselect there scrolls up.
     */
    @Test
    fun reselectScrollsOnceAndReturnsKeepTheScroll() {
        // Short enough that the staged Settings list overflows on any display.
        showShell(runtime(staging = true), height = SHORT_SHELL)
        compose.onNodeWithTag(Tags.NAV_SETTINGS).performClick()
        val top = identityRowTop()
        // A reselect at the root, before scrolling: the count is now 1.
        compose.onNodeWithTag(Tags.NAV_SETTINGS).performClick()
        compose.onNodeWithTag(Tags.SETTINGS_LIST).performScrollToNode(hasTestTag(Tags.DEV_TX_FAILING))
        val scrolledTo = rowTop(Tags.DEV_TX_FAILING)
        assertTrue("the list scrolled", identityRowTop()?.let { it < top!! } ?: true)
        compose.runOnUiThread { shell.openDetail(UmshKey.YourIdentity) }
        compose.onNodeWithTag(Tags.YOUR_IDENTITY).assertIsDisplayed()
        back()
        compose.onNodeWithTag(Tags.SETTINGS_ROOT).assertIsDisplayed()
        assertEquals(scrolledTo, rowTop(Tags.DEV_TX_FAILING))
        compose.onNodeWithTag(Tags.NAV_SETTINGS).performClick()
        compose.waitUntil(TIMEOUT) { identityRowTop() == top }
    }

    private fun rowTop(tag: String): Float? = compose.waitForIdle().let {
        compose.onAllNodesWithTag(tag).fetchSemanticsNodes().singleOrNull()?.boundsInRoot?.top
    }

    private fun identityRowTop(): Float? = rowTop(Tags.SETTINGS_YOUR_IDENTITY)

    @Test
    fun backPopsThenReturnsToConversations() {
        showShell(runtime())
        compose.onNodeWithTag(Tags.NAV_SETTINGS).performClick()
        compose.onNodeWithTag(Tags.SETTINGS_YOUR_IDENTITY).performClick()
        compose.onNodeWithTag(Tags.TOP_BAR_BACK).performClick()
        compose.onNodeWithTag(Tags.SETTINGS_ROOT).assertIsDisplayed()
        compose.onNodeWithTag(Tags.SETTINGS_YOUR_IDENTITY).performClick()
        back()
        compose.onNodeWithTag(Tags.SETTINGS_ROOT).assertIsDisplayed()
        // At the root of Settings (or Peers, or Map), Back selects Conversations.
        back()
        compose.onNodeWithTag(Tags.CONVERSATIONS_ROOT).assertIsDisplayed()
        compose.onNodeWithTag(Tags.NAV_CONVERSATIONS).assertIsSelected()
        compose.onNodeWithTag(Tags.NAV_MAP).performClick()
        compose.onNodeWithTag(Tags.MAP_ROOT).assertIsDisplayed()
        back()
        compose.onNodeWithTag(Tags.CONVERSATIONS_ROOT).assertIsDisplayed()
    }

    @Test
    fun aThreadHidesTheBar() {
        val runtime = runtime()
        showShell(runtime)
        // A stored conversation's: the shell closes a thread with none.
        val public = runtime.appState.value!!.conversations.first().address
        compose.runOnUiThread { shell.openDetail(UmshKey.Thread(public)) }
        compose.onNodeWithTag(Tags.THREAD).assertIsDisplayed()
        compose.waitUntil(TIMEOUT) {
            runCatching { compose.onNodeWithTag(Tags.NAV_CONVERSATIONS).assertIsNotDisplayed() }.isSuccess
        }
        compose.onNodeWithTag(Tags.TOP_BAR_BACK).performClick()
        compose.onNodeWithTag(Tags.CONVERSATIONS_ROOT).assertIsDisplayed()
        compose.waitUntil(TIMEOUT) {
            runCatching { compose.onNodeWithTag(Tags.NAV_CONVERSATIONS).assertIsDisplayed() }.isSuccess
        }
    }

    /**
     * `list-detail.svg` board 1 and `navigation.svg`'s rail: on a tablet a
     * thread opens beside the list, and the navigation stays.
     */
    @Test
    fun aTabletShowsTheRailAndTheThreadBesideTheList() {
        val runtime = runtime()
        showShell(runtime, window = TestWindows.Tablet)
        // The rail, not the bar (it composes its header more than once).
        assertTrue(compose.onAllNodesWithTag(Tags.RAIL_HEADER).fetchSemanticsNodes().isNotEmpty())
        compose.onNodeWithTag(Tags.CONVERSATIONS_ROOT).assertIsDisplayed()
        val public = runtime.appState.value!!.conversations.first().address
        compose.runOnUiThread { shell.openDetail(UmshKey.Thread(public)) }
        compose.onNodeWithTag(Tags.THREAD).assertIsDisplayed()
        compose.onNodeWithTag(Tags.CONVERSATIONS_ROOT).assertIsDisplayed()
        compose.onNodeWithTag(Tags.NAV_CONVERSATIONS).assertIsDisplayed()
        // Beside its list a thread has no Back: the list is right there.
        compose.onNodeWithTag(Tags.TOP_BAR_BACK).assertDoesNotExist()
    }

    @Test
    fun backStacksSurviveRecreation() {
        val restoration = StateRestorationTester(compose)
        val runtime = runtime()
        showShell(runtime, restoration)
        val public = runtime.appState.value!!.conversations.first().address
        compose.onNodeWithTag(Tags.NAV_SETTINGS).performClick()
        compose.onNodeWithTag(Tags.SETTINGS_YOUR_IDENTITY).performClick()
        compose.runOnUiThread { shell.select(Destination.Conversations) }
        compose.runOnUiThread { shell.push(UmshKey.Thread(public)) }
        compose.waitForIdle()
        restoration.emulateSavedInstanceStateRestore()
        assertEquals(Destination.Conversations, shell.selected)
        assertEquals(listOf(UmshKey.ConversationsRoot, UmshKey.Thread(public)), shell.currentStack.toList())
        assertEquals(listOf(UmshKey.SettingsRoot, UmshKey.YourIdentity), shell.stacks.getValue(Destination.Settings).toList())
        compose.onNodeWithTag(Tags.THREAD).assertIsDisplayed()
    }

    @Test
    fun noRadioShowsItsBannerUnderTheTopBar() {
        showShell(runtime())
        compose.onNodeWithTag(Tags.RADIO_BANNER).assertIsDisplayed()
        val bar = compose.onNodeWithTag(Tags.TOP_APP_BAR).fetchSemanticsNode().boundsInRoot
        val banner = compose.onNodeWithTag(Tags.RADIO_BANNER).fetchSemanticsNode().boundsInRoot
        assertTrue("$banner under $bar", banner.top >= bar.bottom)
        val context = compose.activity
        val description = compose.onNodeWithTag(Tags.RADIO_CONTROL).fetchSemanticsNode()
            .config[SemanticsProperties.ContentDescription].single()
        assertEquals(context.getString(R.string.radio_tb_not_set_up), description)
    }

    @Test
    fun theStagedRadioIsConnectedAndTheBadgeCountsConversations() {
        val runtime = runtime(staging = true)
        withTimeoutBlocking { runtime.radio.first { it?.batteryPercent != null } }
        showShell(runtime)
        compose.onNodeWithTag(Tags.RADIO_BANNER).assertDoesNotExist()
        val radio = runtime.radio.value!!
        val description = compose.onNodeWithTag(Tags.RADIO_CONTROL).fetchSemanticsNode()
            .config[SemanticsProperties.ContentDescription].single()
        val context = compose.activity
        val percent = radio.batteryPercent!!
        assertTrue(description, description.startsWith(context.getString(R.string.radio_tb_name, radio.name)))
        assertTrue(description, description.contains(context.getString(R.string.radio_tb_connected)))
        assertTrue(
            description,
            description.contains(context.resources.getQuantityString(R.plurals.radio_tb_battery, percent, percent)),
        )
        // With a radio, the control opens Radio Detail.
        compose.onNodeWithTag(Tags.RADIO_CONTROL).assert(hasClickAction())

        val unread = runtime.appState.value!!.conversations.count { it.unreadCount > 0 }
        assertTrue("the seed has unread conversations", unread > 0)
        // What TalkBack reads on the Conversations item: its label, and the count beside it.
        val item = compose.onNodeWithTag(Tags.NAV_CONVERSATIONS).fetchSemanticsNode().config
        val count = context.resources.getQuantityString(R.plurals.nav_unread_conversations, unread, unread)
        assertTrue(item.toString(), count in item.getOrElse(SemanticsProperties.ContentDescription) { emptyList() })
        assertTrue(
            item.toString(),
            context.getString(R.string.nav_conversations) in item.getOrElse(SemanticsProperties.Text) { emptyList() }.map { it.text },
        )
    }

    @Test
    fun theStagedLinkGoingDownShowsDisconnected() {
        val runtime = runtime(staging = true)
        withTimeoutBlocking { runtime.radio.first { it?.batteryPercent != null } }
        showShell(runtime)
        compose.onNodeWithTag(Tags.NAV_SETTINGS).performClick()
        compose.onNodeWithTag(Tags.SETTINGS_LIST).performScrollToNode(hasTestTag(Tags.DEV_LINK_UP))
        compose.onNodeWithTag(Tags.DEV_LINK_UP).performClick()
        compose.waitUntil(TIMEOUT) {
            runCatching { compose.onNodeWithTag(Tags.RADIO_BANNER).assertIsDisplayed() }.isSuccess
        }
        val context = compose.activity
        val description = compose.onNodeWithTag(Tags.RADIO_CONTROL).fetchSemanticsNode()
            .config[SemanticsProperties.ContentDescription].single()
        assertTrue(description, description.contains(context.getString(R.string.radio_tb_disconnected)))
        // The last reading stays, as a reading from before: never as live.
        val percent = runtime.radio.value!!.batteryPercent!!
        assertTrue(
            description,
            description.contains(context.resources.getQuantityString(R.plurals.radio_tb_last_battery, percent, percent)),
        )
        compose.onNodeWithTag(Tags.SETTINGS_LIST).performScrollToNode(hasTestTag(Tags.DEV_LINK_UP))
        compose.onNodeWithTag(Tags.DEV_LINK_UP).performClick()
        compose.waitUntil(TIMEOUT) {
            runCatching { compose.onNodeWithTag(Tags.RADIO_BANNER).assertDoesNotExist() }.isSuccess
        }
    }

    /**
     * Manage device in each place it opens (§2.3, D12): above a node's page
     * on Peers, Conversations and Map, above Radio Detail in Settings and
     * above the shell; its category above it; Back from each returns to the
     * page that opened it. A restored stack reopens its device.
     */
    @Test
    fun manageDeviceOpensWhereItsPageIsAndBackReturns() {
        val restoration = StateRestorationTester(compose)
        val runtime = runtime(staging = true)
        withTimeoutBlocking { runtime.radio.first { it?.provisioning != null && it.linkId != null } }
        val node = runtime.appState.value!!.peers.first { !it.isCompanionRadio }.address
        showShell(runtime, restoration)
        val radio = ManageTarget.Radio(runtime.radio.value!!.linkId!!)

        for (destination in listOf(Destination.Peers, Destination.Conversations, Destination.Map)) {
            compose.runOnUiThread {
                shell.select(destination)
                shell.push(destination, UmshKey.PeerPage(node, destination))
            }
            compose.waitUntil(TIMEOUT) { compose.onAllNodesWithTag(Tags.PEER_VERB_MANAGE).fetchSemanticsNodes().isNotEmpty() }
            compose.onNodeWithTag(Tags.PEER_VERB_MANAGE).performClick()
            val manage = UmshKey.ManageDevice(ManageTarget.Peer(node), destination)
            compose.waitUntil(TIMEOUT) { shell.stacks.getValue(destination).last() == manage }
            compose.waitUntil(TIMEOUT) { compose.onAllNodesWithTag(Tags.MANAGE_DEVICE).fetchSemanticsNodes().isNotEmpty() }
            compose.runOnUiThread { shell.openManageCategory(manage, UlcpManageCategory.POWER) }
            compose.waitUntil(TIMEOUT) { compose.onAllNodesWithTag(Tags.MANAGE_CATEGORY).fetchSemanticsNodes().isNotEmpty() }
            back()
            assertEquals(manage, shell.stacks.getValue(destination).last())
            back()
            assertEquals(UmshKey.PeerPage(node, destination), shell.stacks.getValue(destination).last())
            compose.onNodeWithTag(Tags.PEER_PAGE).assertIsDisplayed()
        }

        // Radio Detail in Settings, and above the shell.
        compose.runOnUiThread {
            shell.select(Destination.Settings)
            shell.openDetail(Destination.Settings, UmshKey.RadioDetail)
        }
        compose.waitUntil(TIMEOUT) { compose.onAllNodesWithTag(Tags.RADIO_DETAIL_MANAGE).fetchSemanticsNodes().isNotEmpty() }
        compose.onNodeWithTag(Tags.RADIO_DETAIL_MANAGE).performScrollTo().performClick()
        compose.waitUntil(TIMEOUT) { shell.stacks.getValue(Destination.Settings).last() == UmshKey.ManageDevice(radio, Destination.Settings) }
        back()
        assertEquals(UmshKey.RadioDetail, shell.stacks.getValue(Destination.Settings).last())
        // Above the shell, as the radio control opens it from another destination.
        compose.runOnUiThread {
            shell.select(Destination.Conversations)
            shell.openRadioDetail()
            shell.openManageDevice(radio, null)
        }
        compose.waitUntil(TIMEOUT) { compose.onAllNodesWithTag(Tags.MANAGE_DEVICE).fetchSemanticsNodes().isNotEmpty() }
        back()
        assertEquals(UmshKey.RadioDetail, shell.appStack.last())
        compose.runOnUiThread { shell.popAppPage() }

        // Restored, a node's Manage device opens its device again.
        compose.runOnUiThread {
            shell.select(Destination.Peers)
            shell.push(Destination.Peers, UmshKey.ManageDevice(ManageTarget.Peer(node), Destination.Peers))
        }
        compose.waitForIdle()
        restoration.emulateSavedInstanceStateRestore()
        assertEquals(UmshKey.ManageDevice(ManageTarget.Peer(node), Destination.Peers), shell.stacks.getValue(Destination.Peers).last())
        compose.waitUntil(TIMEOUT) { compose.onAllNodesWithTag(Tags.MANAGE_CARD).fetchSemanticsNodes().isNotEmpty() }
    }

    /**
     * A restored Manage device naming the setup flow's device (P4k): with
     * no flow holding one, as after process death, it pops itself with
     * whatever is above it, and the flow reopens at its goal chooser.
     */
    @Test
    fun aRestoredSetupManagementPagePopsItself() {
        val runtime = runtime(staging = true)
        val manage = UmshKey.ManageDevice(ManageTarget.Setup, null)
        showShell(runtime) { state ->
            state.openDeviceSetup()
            state.appStack.add(manage)
            state.openManageCategory(manage, UlcpManageCategory.IDENTITY)
        }
        compose.waitUntil(TIMEOUT) { shell.appStack.toList() == listOf(UmshKey.Shell, UmshKey.DeviceSetup) }
        compose.waitUntil(TIMEOUT) { compose.onAllNodesWithTag(Tags.SETUP_GOAL).fetchSemanticsNodes().isNotEmpty() }
        assertEquals(null, runtime.setupDevice.value)
    }

    // --- P5g: large screens -------------------------------------------------

    private fun present(tag: String) = compose.onAllNodesWithTag(tag).fetchSemanticsNodes().isNotEmpty()

    private fun selected(tag: String) =
        compose.onNodeWithTag(tag).fetchSemanticsNode().config.getOrNull(SemanticsProperties.Selected) == true

    private fun draft(): String = compose.onNodeWithTag(Tags.COMPOSER_FIELD).fetchSemanticsNode()
        .config.getOrNull(SemanticsProperties.EditableText)?.text.orEmpty()

    /**
     * A phone on its side (D24): the rail and one pane. A thread opened
     * from the list is alone, with Back, and its row is not highlighted.
     */
    @Test
    fun aPhoneOnItsSideShowsTheRailAndOnePane() {
        val runtime = runtime()
        showShell(runtime, window = TestWindows.LandscapePhone)
        assertTrue(present(Tags.RAIL_HEADER))
        val public = runtime.appState.value!!.conversations.first().address
        compose.onNodeWithTag(Tags.conversationRow(public)).performClick()
        compose.onNodeWithTag(Tags.THREAD).assertIsDisplayed()
        compose.waitUntil(TIMEOUT) { !present(Tags.CONVERSATIONS_ROOT) }
        compose.onNodeWithTag(Tags.TOP_BAR_BACK).assertIsDisplayed().performClick()
        compose.onNodeWithTag(Tags.CONVERSATIONS_ROOT).assertIsDisplayed()
        assertTrue("no row is highlighted with one pane", !selected(Tags.conversationRow(public)))
        assertTrue(!present(Tags.PANE_DRAG_HANDLE))
    }

    /**
     * Two panes, then a phone's window, then two panes again, all in one
     * composition, as a window resized in place is (a size change alone
     * does not recreate the activity): with the thread on screen throughout,
     * each destination keeps its stack, and the thread keeps its draft, its
     * place in the transcript, and its row highlighted beside the list.
     */
    @Test
    fun aWindowChangingSizeKeepsStacksSelectionDraftAndPlace() {
        val runtime = runtime(staging = true)
        val window = SwitchableWindow(TestWindows.Tablet)
        showShell(runtime, switchable = window)
        // The longest transcript, to have somewhere to scroll back to.
        val address = runBlocking {
            runtime.appState.value!!.conversations.map { it.address to runtime.messageCount(it.address) }.maxBy { it.second }.first
        }
        compose.runOnUiThread {
            shell.openDetail(Destination.Settings, UmshKey.Notifications)
            shell.select(Destination.Conversations)
            shell.openDetail(Destination.Conversations, UmshKey.Thread(address))
        }
        compose.onNodeWithTag(Tags.THREAD).assertIsDisplayed()
        compose.onNodeWithTag(Tags.COMPOSER_FIELD).performTextInput("On my way")
        compose.waitUntil(TIMEOUT) { shownMessages().isNotEmpty() }
        val newest = shownMessages().last()
        // Back through the transcript, well clear of the newest message.
        repeat(3) { compose.onNodeWithTag(Tags.TRANSCRIPT).performTouchInput { swipeDown() } }
        compose.waitForIdle()
        val place = shownMessages()
        assertTrue("$newest is scrolled away", newest !in place && place.isNotEmpty())
        val conversations = shell.stacks.getValue(Destination.Conversations).toList()
        val settings = shell.stacks.getValue(Destination.Settings).toList()
        assertTrue(selected(Tags.conversationRow(address)))

        for (next in listOf(TestWindows.Phone, TestWindows.Tablet)) {
            compose.runOnUiThread { window.switchWindow(next) }
            compose.waitForIdle()
            compose.onNodeWithTag(Tags.THREAD).assertIsDisplayed()
            val shown = shownMessages()
            assertTrue("$shown keeps a message of $place", shown.any { it in place } && newest !in shown)
            assertEquals(conversations, shell.stacks.getValue(Destination.Conversations).toList())
            assertEquals(settings, shell.stacks.getValue(Destination.Settings).toList())
            assertEquals("On my way", draft())
            if (next == TestWindows.Phone) {
                compose.onNodeWithTag(Tags.TOP_BAR_BACK).assertIsDisplayed()
                assertTrue(!present(Tags.CONVERSATIONS_ROOT))
            } else {
                compose.onNodeWithTag(Tags.CONVERSATIONS_ROOT).assertIsDisplayed()
                assertTrue(selected(Tags.conversationRow(address)))
            }
        }
        compose.runOnUiThread { shell.select(Destination.Settings) }
        compose.onNodeWithTag(Tags.NOTIFICATIONS_PAGE).assertIsDisplayed()
    }

    /** The messages on screen in the transcript, oldest first (it is laid out from the bottom). */
    private fun shownMessages(): List<String> {
        val transcript = compose.onNodeWithTag(Tags.TRANSCRIPT).fetchSemanticsNode().boundsInRoot
        return compose.onAllNodes(SemanticsMatcher("a message") { it.config.getOrNull(SemanticsProperties.TestTag)?.startsWith("message/") == true })
            .fetchSemanticsNodes()
            .filter { it.boundsInRoot.overlaps(transcript) && it.boundsInRoot.height > 0f }
            .sortedBy { it.boundsInRoot.top }
            .map { it.config[SemanticsProperties.TestTag] }
    }

    /**
     * A fold's hinge sets the split (D25), flat or half open like a book:
     * the list on one side, the detail on the other, and no drag handle.
     * On the same screen with no hinge, the handle is back.
     */
    @Test
    fun aFoldPutsTheListAndTheDetailEitherSideOfItsHinge() = FoldScreen.use {
        val runtime = runtime()
        val window = SwitchableWindow(TestWindows.FoldFlat)
        showShell(runtime, switchable = window)
        val public = runtime.appState.value!!.conversations.first().address
        compose.runOnUiThread { shell.openDetail(Destination.Conversations, UmshKey.Thread(public)) }
        for (fold in listOf(TestWindows.FoldFlat, TestWindows.FoldBook)) {
            compose.runOnUiThread { window.switchWindow(fold) }
            compose.waitForIdle()
            val hinge = fold.windowPosture.hingeList.single().bounds
            val list = compose.onNodeWithTag(Tags.CONVERSATIONS_ROOT).fetchSemanticsNode().boundsInRoot
            val detail = compose.onNodeWithTag(Tags.THREAD).fetchSemanticsNode().boundsInRoot
            assertTrue("$list before the hinge at $hinge", list.right <= hinge.left + 1f)
            assertTrue("$detail after the hinge at $hinge", detail.left >= hinge.right - 1f)
            assertTrue(!present(Tags.PANE_DRAG_HANDLE))
        }
        compose.runOnUiThread { window.switchWindow(TestWindows.Tablet) }
        compose.waitUntil(TIMEOUT) { present(Tags.PANE_DRAG_HANDLE) }
    }

    /**
     * A page beside its list is a card (G2), Manage device among them
     * (D21), and so is a list's empty detail; the same pages on Map's
     * stack, which has no list, are not.
     */
    @Test
    fun aDetailIsACardBesideItsListAndNotOnTheMapStack() {
        val runtime = runtime(staging = true)
        withTimeoutBlocking { runtime.radio.first { it?.provisioning != null && it.linkId != null } }
        val node = runtime.appState.value!!.peers.first { !it.isCompanionRadio }.address
        val radio = ManageTarget.Radio(runtime.radio.value!!.linkId!!)
        showShell(runtime, window = TestWindows.Tablet)
        fun inCard(tag: String) = compose.onAllNodes(hasTestTag(tag) and hasAnyAncestor(hasTestTag(Tags.DETAIL_CARD)))
            .fetchSemanticsNodes().isNotEmpty()

        // With nothing open, a list's empty detail is the card too (list-detail.svg 1 and 2).
        compose.waitUntil(TIMEOUT) { inCard(Tags.EMPTY_DETAIL) }
        compose.runOnUiThread { shell.select(Destination.Peers) }
        compose.waitUntil(TIMEOUT) { present(Tags.PEERS_ROOT) && inCard(Tags.EMPTY_DETAIL) }

        // Peers is shown already: selecting it again would be a reselect, back to its root.
        compose.runOnUiThread { shell.openDetail(Destination.Peers, UmshKey.PeerPage(node, Destination.Peers)) }
        compose.waitUntil(TIMEOUT) { inCard(Tags.PEER_PAGE) }
        compose.runOnUiThread {
            shell.select(Destination.Settings)
            shell.openDetail(Destination.Settings, UmshKey.RadioDetail)
            shell.openManageDevice(radio, Destination.Settings)
        }
        compose.waitUntil(TIMEOUT) { inCard(Tags.MANAGE_DEVICE) }

        compose.runOnUiThread {
            shell.select(Destination.Map)
            shell.push(Destination.Map, UmshKey.PeerPage(node, Destination.Map))
        }
        compose.waitUntil(TIMEOUT) { present(Tags.PEER_PAGE) }
        compose.waitForIdle()
        assertTrue(!present(Tags.DETAIL_CARD))
        compose.runOnUiThread { shell.openManageDevice(ManageTarget.Peer(node), Destination.Map) }
        compose.waitUntil(TIMEOUT) { present(Tags.MANAGE_DEVICE) }
        compose.waitForIdle()
        assertTrue(!present(Tags.DETAIL_CARD))
    }

    private fun <T> withTimeoutBlocking(block: suspend () -> T): T = runBlocking { withTimeout(TIMEOUT) { block() } }

    private companion object {
        const val TIMEOUT = 30_000L
        val SHORT_SHELL = 400.dp
    }
}
