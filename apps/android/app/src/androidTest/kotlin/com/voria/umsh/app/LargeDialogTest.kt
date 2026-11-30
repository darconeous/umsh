package com.voria.umsh.app

import android.Manifest
import android.os.Build
import android.view.KeyEvent
import androidx.activity.ComponentActivity
import androidx.compose.material3.adaptive.WindowAdaptiveInfo
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.SemanticsNodeInteraction
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.click
import androidx.compose.ui.test.hasAnyAncestor
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.isRoot
import androidx.compose.ui.test.junit4.StateRestorationTester
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.performTextReplacement
import androidx.compose.ui.test.performTouchInput
import androidx.test.platform.app.InstrumentationRegistry
import com.voria.umsh.core.MobileAppLifecycle
import com.voria.umsh.core.MobileDraftKind
import com.voria.umsh.core.MobileManagementDraft
import com.voria.umsh.core.MobileSetupApplyOutcome
import com.voria.umsh.core.MobileSetupDraft
import com.voria.umsh.core.MobileSetupResult
import com.voria.umsh.core.UlcpManageCategory
import com.voria.umsh.designsystem.LocalWindowOverride
import com.voria.umsh.designsystem.UmshTheme
import com.voria.umsh.features.devicesetup.SetupSession
import com.voria.umsh.features.regions.RegionRequest
import com.voria.umsh.features.remotemanagement.ManageTarget
import com.voria.umsh.features.remotemanagement.fields.NumberEntry
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test

/**
 * Pages and dialogs above the shell on large windows (D22, D23,
 * `large-screen-dialogs.svg`, `large-screen-pages.svg`): beside the rail
 * from 600 dp, the short forms in the dialog surface on a large window,
 * and over the whole window on a phone.
 */
class LargeDialogTest {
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

    private fun showShell(
        runtime: AppRuntime,
        window: WindowAdaptiveInfo = TestWindows.Tablet,
        switchable: SwitchableWindow? = null,
        restoration: StateRestorationTester? = null,
    ) {
        val content: @Composable () -> Unit = {
            UmshTheme(fallbackScheme = true) {
                CompositionLocalProvider(
                    LocalAppRuntime provides runtime,
                    LocalAppCoreHost provides fresh.host,
                    LocalWindowOverride provides (switchable?.current ?: window),
                ) {
                    val state = rememberShellState()
                    shell = state
                    UmshShell(state)
                }
            }
        }
        if (restoration != null) restoration.setContent(content) else compose.setContent(content)
    }

    private fun present(tag: String) = compose.onAllNodesWithTag(tag).fetchSemanticsNodes().isNotEmpty()

    private fun within(tag: String, container: String) =
        compose.onAllNodes(hasTestTag(tag) and hasAnyAncestor(hasTestTag(container))).fetchSemanticsNodes().isNotEmpty()

    private fun key(code: Int) {
        compose.waitForIdle()
        InstrumentationRegistry.getInstrumentation().sendKeyDownUpSync(code)
        compose.waitForIdle()
    }

    private fun typedName(): String = compose.onNodeWithTag(Tags.CHANNEL_CREATE_NAME).fetchSemanticsNode()
        .config.getOrNull(SemanticsProperties.EditableText)?.text.orEmpty()

    private fun openNewChannel() {
        compose.runOnUiThread {
            shell.select(Destination.Settings)
            shell.openChannels()
            shell.openChannelCreate()
        }
        compose.waitUntil(TIMEOUT) { present(Tags.CHANNEL_CREATE_NAME) }
    }

    private fun rail(): SemanticsNodeInteraction = compose.onAllNodesWithTag(Tags.NAV_SETTINGS)[0]

    private val context get() = InstrumentationRegistry.getInstrumentation().targetContext

    private val application get() = context.applicationContext as TestUmshApplication

    private fun click(tag: String) {
        compose.waitUntil(TIMEOUT) { present(tag) }
        // A top bar's action is in no scrolling list.
        runCatching { compose.onNodeWithTag(tag).performScrollTo() }
        compose.onNodeWithTag(tag).performClick()
    }

    /** No notification ask over what a test draws. */
    private fun askNoNotifications() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            InstrumentationRegistry.getInstrumentation().uiAutomation.grantRuntimePermission(context.packageName, Manifest.permission.POST_NOTIFICATIONS)
        }
        runBlocking { fresh.host.preferences.setNotificationsAsked() }
    }

    /**
     * The first hour's gate (P5h): New channel's surface is drawn in the
     * app's own window, one root with the rail beside it, so a page in it
     * reads the window the app has. A dialog window would be a root of its
     * own, reading its own size.
     */
    @Test
    fun theSurfaceIsDrawnInTheAppsWindow() = TabletScreen.use {
        showShell(runtime())
        openNewChannel()
        assertTrue(within(Tags.CHANNEL_CREATE, Tags.DIALOG_SURFACE))
        assertEquals(1, compose.onAllNodes(isRoot()).fetchSemanticsNodes().size)
        val surface = compose.onNodeWithTag(Tags.DIALOG_SURFACE).fetchSemanticsNode().boundsInWindow
        val rail = rail().fetchSemanticsNode().boundsInWindow
        assertTrue("$surface beside $rail", surface.left >= rail.right)
    }

    /**
     * Back on a surface closes it (Esc, which goes back in the app's
     * activity, in `MainActivityTest`), never the page beneath it, which
     * stays composed with Back handlers of its own: Regions for this place
     * over Device setup's form. While Set up writes, a rail selection
     * changes nothing; once it lands, the rail closes the flow.
     */
    @Test
    fun backOnASurfaceClosesItAndTheRailWaitsForSetUp() = TabletScreen.use {
        askNoNotifications()
        val gate = CompletableDeferred<Unit>()
        application.setupSessionWrapper = { real -> Answering(real) { gate.await(); MobileSetupResult.Configured(false) } }
        val runtime = runtime(staging = true)
        runBlocking { withTimeout(TIMEOUT) { runtime.radio.first { it?.carriesThisPhone == true && it.provisioning != null } } }
        showShell(runtime)
        compose.runOnUiThread { shell.openDeviceSetup() }
        click(Tags.SETUP_GOAL_REPEATER)
        compose.waitUntil(TIMEOUT) { present(Tags.SETUP_LIST) }
        click(Tags.setupRow(fresh.stagedAir.administeredDevices().first { it.name == RALSTON }.linkId))
        compose.waitUntil(ATTACH_TIMEOUT) { present(Tags.SETUP_FORM) && present(Tags.SETUP_NAME) }

        compose.runOnUiThread { shell.openSetupRegionSuggestion(RegionRequest(listOf("OAK"), null)) }
        compose.waitUntil(TIMEOUT) { present(Tags.REGION_SUGGESTION) }
        assertTrue(within(Tags.REGION_SUGGESTION, Tags.DIALOG_SURFACE))
        key(KeyEvent.KEYCODE_BACK)
        compose.waitUntil(TIMEOUT) { !present(Tags.REGION_SUGGESTION) }
        assertTrue(present(Tags.SETUP_FORM))
        assertEquals(listOf(UmshKey.Shell, UmshKey.DeviceSetup), shell.appStack.toList())

        click(Tags.SETUP_APPLY)
        compose.waitUntil(TIMEOUT) { !present(Tags.SETUP_APPLY) }
        val selected = shell.selected
        compose.onAllNodesWithTag(Tags.NAV_PEERS)[0].performClick()
        compose.waitForIdle()
        Thread.sleep(SETTLE_MS)
        assertEquals(listOf(UmshKey.Shell, UmshKey.DeviceSetup), shell.appStack.toList())
        assertEquals(selected, shell.selected)
        gate.complete(Unit)
        compose.waitUntil(APPLY_TIMEOUT) { present(Tags.SETUP_RESULT) }
        compose.onAllNodesWithTag(Tags.NAV_PEERS)[0].performClick()
        compose.waitUntil(TIMEOUT) { shell.appStack.size == 1 && shell.selected == Destination.Peers }
    }

    /**
     * A rail selection asks a Manage page with an edit (AP-4): Keep editing
     * stays; a window crossing 600 dp while it asks lets the rail go, so a
     * later selection asks again; Discard closes the pages and switches.
     */
    @Test
    fun aRailSelectionAsksAManagePageWithAnEdit() {
        askNoNotifications()
        val runtime = runtime(staging = true)
        val target = runBlocking {
            ManageTarget.Radio(withTimeout(TIMEOUT) { runtime.radio.first { it?.linkId != null && it.provisioning != null } }!!.linkId!!)
        }
        val probe = runBlocking { runtime.openManagement(target).await() }
        val window = SwitchableWindow(TestWindows.Tablet)
        showShell(runtime, switchable = window)
        compose.runOnUiThread {
            shell.select(Destination.Settings)
            shell.appStack.addAll(
                listOf(UmshKey.RadioDetail, UmshKey.ManageDevice(target, null), UmshKey.ManageCategory(target, UlcpManageCategory.RADIO, null)),
            )
        }
        compose.waitUntil(TIMEOUT) { probe.view.value.readings[UlcpManageCategory.RADIO]?.isFresh == true && !probe.view.value.busy }
        val power = (probe.draft(MobileDraftKind.RADIO) as MobileManagementDraft.Radio).draft.transmitPowerDbm
        val field = Tags.manageProperty(power.propertyId)
        compose.waitUntil(TIMEOUT) { present(field) }
        val locale = context.resources.configuration.locales[0]
        compose.onNodeWithTag(field).performScrollTo().performTextReplacement(NumberEntry(locale).text(power.reported - 2))
        compose.waitUntil(TIMEOUT) { present(Tags.MANAGE_APPLY) }
        val pages = shell.appStack.toList()

        compose.onAllNodesWithTag(Tags.NAV_PEERS)[0].performClick()
        compose.waitUntil(TIMEOUT) { present(Tags.MANAGE_LEAVE_DIALOG) }
        compose.onNodeWithTag(Tags.MANAGE_LEAVE_KEEP).performClick()
        compose.waitUntil(TIMEOUT) { !present(Tags.MANAGE_LEAVE_DIALOG) }
        assertEquals(pages, shell.appStack.toList())
        assertEquals(Destination.Settings, shell.selected)

        compose.onAllNodesWithTag(Tags.NAV_PEERS)[0].performClick()
        compose.waitUntil(TIMEOUT) { present(Tags.MANAGE_LEAVE_DIALOG) }
        compose.runOnUiThread { window.switchWindow(TestWindows.Phone) }
        compose.waitUntil(TIMEOUT) { present(Tags.MANAGE_LEAVE_DIALOG) && !present(Tags.RAIL_HEADER) }
        compose.onNodeWithTag(Tags.MANAGE_LEAVE_KEEP).performClick()
        compose.waitUntil(TIMEOUT) { !present(Tags.MANAGE_LEAVE_DIALOG) }
        compose.runOnUiThread { window.switchWindow(TestWindows.Tablet) }
        compose.waitUntil(TIMEOUT) { present(Tags.RAIL_HEADER) && present(Tags.MANAGE_APPLY) }

        // The rail still answers: it asks again.
        compose.onAllNodesWithTag(Tags.NAV_PEERS)[0].performClick()
        compose.waitUntil(TIMEOUT) { present(Tags.MANAGE_LEAVE_DIALOG) }
        compose.onNodeWithTag(Tags.MANAGE_LEAVE_DISCARD).performClick()
        compose.waitUntil(TIMEOUT) { shell.appStack.size == 1 && shell.selected == Destination.Peers }
        probe.release()
    }

    /**
     * The composer beneath Radio Detail beside the rail lets focus go: a
     * key typed with the page up never reaches the covered conversation.
     */
    @Test
    fun aCoveredComposerTakesNoKeys() = TabletScreen.use {
        val runtime = runtime(staging = true)
        val node = runBlocking {
            withTimeout(TIMEOUT) { runtime.appState.first { state -> state!!.peers.any { !it.isCompanionRadio } } }
        }!!.peers.first { !it.isCompanionRadio }.address
        runBlocking { withTimeout(TIMEOUT) { runtime.radio.first { it?.linkId != null } } }
        showShell(runtime)
        compose.runOnUiThread { shell.openConversation(node) }
        compose.waitUntil(TIMEOUT) { present(Tags.COMPOSER_FIELD) }
        compose.onNodeWithTag(Tags.COMPOSER_FIELD).performClick()
        compose.waitUntil(TIMEOUT) { compose.onNodeWithTag(Tags.COMPOSER_FIELD).fetchSemanticsNode().config.getOrNull(SemanticsProperties.Focused) == true }

        compose.onAllNodes(hasTestTag(Tags.RADIO_CONTROL) and hasAnyAncestor(hasTestTag(Tags.RAIL_HEADER)))[0].performClick()
        compose.waitUntil(TIMEOUT) { present(Tags.RADIO_DETAIL) }
        key(KeyEvent.KEYCODE_A)
        compose.runOnUiThread { shell.popAppPage() }
        compose.waitUntil(TIMEOUT) { shell.appStack.size == 1 && present(Tags.COMPOSER_FIELD) }
        val typed = compose.onNodeWithTag(Tags.COMPOSER_FIELD).fetchSemanticsNode().config.getOrNull(SemanticsProperties.EditableText)?.text.orEmpty()
        assertEquals("", typed)
    }

    /**
     * A field beneath a surface lets focus go: New channel's name, typed
     * in, then Choose a radio over it; a key typed then never reaches it.
     */
    @Test
    fun aFieldBeneathASurfaceTakesNoKeys() = TabletScreen.use {
        val runtime = runtime(staging = true)
        runBlocking { withTimeout(TIMEOUT) { runtime.radio.first { it?.linkId != null } } }
        showShell(runtime)
        openNewChannel()
        compose.onNodeWithTag(Tags.CHANNEL_CREATE_NAME).performTextInput("Trail Crew")
        compose.runOnUiThread { shell.openRadioPicker() }
        compose.waitUntil(TIMEOUT) { present(Tags.CHOOSE_RADIO) }
        key(KeyEvent.KEYCODE_A)
        compose.runOnUiThread { shell.popAppPage() }
        compose.waitUntil(TIMEOUT) { !present(Tags.CHOOSE_RADIO) && present(Tags.CHANNEL_CREATE_NAME) }
        assertEquals("Trail Crew", typedName())
    }

    /**
     * AO-1: on a tablet New channel opens in the surface over Settings ›
     * Channels, the rail beside it live, the content beneath unread; no
     * radio control in its bar; the scrim does nothing; Back and Esc close
     * it; and the rail closes it, then switches.
     */
    @Test
    fun onATabletNewChannelOpensInTheSurfaceBesideTheLiveRail() = TabletScreen.use {
        showShell(runtime())
        openNewChannel()
        assertTrue(within(Tags.CHANNEL_CREATE, Tags.DIALOG_SURFACE))
        assertTrue(present(Tags.DIALOG_SCRIM))
        rail().assertIsDisplayed()
        // The rail header's control is the only one.
        assertTrue(!within(Tags.RADIO_CONTROL, Tags.DIALOG_SURFACE))
        // Settings › Channels is drawn beneath, but not read.
        assertTrue(!present(Tags.CHANNELS))
        assertTrue(!present(Tags.SETTINGS_ROOT))

        compose.onNodeWithTag(Tags.CHANNEL_CREATE_NAME).performTextInput("Trail Crew")
        compose.onNodeWithTag(Tags.DIALOG_SCRIM).performTouchInput { click(topLeft + Offset(20f, 20f)) }
        compose.waitForIdle()
        assertEquals("Trail Crew", typedName())

        key(KeyEvent.KEYCODE_BACK)
        // The first Back may only put the keyboard away from the focused field.
        if (present(Tags.DIALOG_SURFACE)) key(KeyEvent.KEYCODE_BACK)
        assertTrue(!present(Tags.DIALOG_SURFACE))
        compose.waitUntil(TIMEOUT) { present(Tags.CHANNELS) }

        // A rail selection closes it, then switches.
        compose.runOnUiThread { shell.openChannelCreate() }
        compose.waitUntil(TIMEOUT) { present(Tags.DIALOG_SURFACE) }
        compose.onAllNodesWithTag(Tags.NAV_PEERS)[0].performClick()
        compose.waitUntil(TIMEOUT) { shell.appStack.size == 1 && shell.selected == Destination.Peers }
        assertTrue(!present(Tags.DIALOG_SURFACE))
    }

    /** AO-5 and the landscape phone: the content-area form beside the rail; on a phone, the whole window. */
    @Test
    fun belowTheLargeDialogSizeNewChannelIsAFullScreenForm() {
        val runtime = runtime()
        val window = SwitchableWindow(TestWindows.Medium)
        showShell(runtime, switchable = window)
        openNewChannel()
        for (next in listOf(TestWindows.Medium, TestWindows.LandscapePhone, TestWindows.FoldBook)) {
            compose.runOnUiThread { window.switchWindow(next) }
            compose.waitUntil(TIMEOUT) { present(Tags.CHANNEL_CREATE) }
            assertTrue("$next", within(Tags.CHANNEL_CREATE, Tags.APP_PAGE_LAYER))
            assertTrue("$next", !present(Tags.DIALOG_SURFACE))
            rail().assertIsDisplayed()
        }
        compose.runOnUiThread { window.switchWindow(TestWindows.Phone) }
        compose.waitUntil(TIMEOUT) { present(Tags.CHANNEL_CREATE) && !present(Tags.APP_PAGE_LAYER) }
        assertTrue(!present(Tags.RAIL_HEADER))
    }

    /** A window changing mid-edit moves New channel between its forms with the typed name (AO-4). */
    @Test
    fun switchingTheWindowMidEditKeepsTheTypedName() {
        val runtime = runtime()
        val window = SwitchableWindow(TestWindows.Tablet)
        showShell(runtime, switchable = window)
        openNewChannel()
        compose.onNodeWithTag(Tags.CHANNEL_CREATE_NAME).performTextInput("Trail Crew")
        for (next in listOf(TestWindows.Phone, TestWindows.FoldFlat, TestWindows.Medium, TestWindows.Tablet)) {
            compose.runOnUiThread { window.switchWindow(next) }
            compose.waitUntil(TIMEOUT) { present(Tags.CHANNEL_CREATE_NAME) }
            compose.waitForIdle()
            assertEquals("$next", "Trail Crew", typedName())
        }
        assertTrue(present(Tags.DIALOG_SURFACE))
    }

    /** Saved and restored, as a recreation does, the surface comes back with the typed name. */
    @Test
    fun aRestoredSurfaceKeepsTheTypedName() {
        val restoration = StateRestorationTester(compose)
        showShell(runtime(), restoration = restoration)
        openNewChannel()
        compose.onNodeWithTag(Tags.CHANNEL_CREATE_NAME).performTextInput("Trail Crew")
        restoration.emulateSavedInstanceStateRestore()
        compose.waitUntil(TIMEOUT) { present(Tags.CHANNEL_CREATE_NAME) }
        assertTrue(within(Tags.CHANNEL_CREATE, Tags.DIALOG_SURFACE))
        assertEquals("Trail Crew", typedName())
    }

    /** The place picker takes the whole content area beside the rail, never the surface. */
    @Test
    fun thePlacePickerKeepsTheContentArea() = TabletScreen.use {
        showShell(runtime())
        // Over Device setup, whose form a place goes back to; a picker for no page closes itself.
        compose.runOnUiThread {
            shell.openDeviceSetup()
            shell.openPlacePicker(SETUP_FORM_ORIGIN, 44.05, -123.09, null)
        }
        compose.waitUntil(TIMEOUT) { present(Tags.PICKER) }
        assertTrue(within(Tags.PICKER, Tags.APP_PAGE_LAYER))
        assertTrue(!present(Tags.DIALOG_SURFACE))
        val picker = compose.onNodeWithTag(Tags.PICKER).fetchSemanticsNode().boundsInRoot
        val area = compose.onNodeWithTag(Tags.APP_PAGE_LAYER).fetchSemanticsNode().boundsInRoot
        assertEquals(area.width, picker.width, 2f)
    }

    /**
     * AP-1 and AP-3: Radio Detail from the rail header sits beside the
     * rail; Choose a radio opens in the surface over it; Back from a page
     * leaves the destination's own stack alone; and a rail selection
     * closes both, then shows the destination as it was left.
     */
    @Test
    fun radioDetailSitsBesideTheRailAndARailSelectionClosesIt() = TabletScreen.use {
        val runtime = runtime(staging = true)
        runBlocking { withTimeout(TIMEOUT) { runtime.radio.first { it?.linkId != null } } }
        showShell(runtime)
        compose.runOnUiThread {
            shell.select(Destination.Settings)
            shell.openDetail(Destination.Settings, UmshKey.About)
            shell.select(Destination.Conversations)
        }
        compose.waitUntil(TIMEOUT) { present(Tags.RAIL_HEADER) }
        compose.onAllNodes(hasTestTag(Tags.RADIO_CONTROL) and hasAnyAncestor(hasTestTag(Tags.RAIL_HEADER)))[0].performClick()
        compose.waitUntil(TIMEOUT) { present(Tags.RADIO_DETAIL) }
        assertTrue(within(Tags.RADIO_DETAIL, Tags.APP_PAGE_LAYER))
        assertEquals(Destination.Conversations, shell.selected)
        assertTrue(!present(Tags.CONVERSATIONS_ROOT))
        // Back closes the page, not a page on a destination's stack beneath.
        key(KeyEvent.KEYCODE_BACK)
        compose.waitUntil(TIMEOUT) { shell.appStack.size == 1 }
        compose.runOnUiThread {
            shell.select(Destination.Settings)
            shell.openRadioDetail()
        }
        compose.waitUntil(TIMEOUT) { present(Tags.RADIO_DETAIL) }
        key(KeyEvent.KEYCODE_BACK)
        compose.waitUntil(TIMEOUT) { shell.appStack.size == 1 }
        assertEquals(UmshKey.About, shell.stacks.getValue(Destination.Settings).last())

        compose.runOnUiThread { shell.openRadioDetail() }
        compose.waitUntil(TIMEOUT) { present(Tags.RADIO_DETAIL) }
        // Pushed over a page already beside the rail, in a later frame.
        compose.runOnUiThread { shell.openRadioPicker() }
        compose.waitUntil(TIMEOUT) { present(Tags.CHOOSE_RADIO) }
        assertTrue(within(Tags.CHOOSE_RADIO, Tags.DIALOG_SURFACE))
        compose.onAllNodesWithTag(Tags.NAV_MAP)[0].performClick()
        compose.waitUntil(TIMEOUT) { shell.appStack.size == 1 && shell.selected == Destination.Map }
        // Shown as it was left: Settings keeps About.
        assertEquals(UmshKey.About, shell.stacks.getValue(Destination.Settings).last())
    }

    /** A sheet raised from a page beside the rail opens over it (a linked peer page's Ping). */
    @Test
    fun aLinkedPeerPageBesideTheRailRaisesItsSheet() = TabletScreen.use {
        val runtime = runtime(staging = true)
        val node = runBlocking {
            withTimeout(TIMEOUT) { runtime.appState.first { state -> state!!.peers.any { !it.isCompanionRadio } } }
        }!!.peers.first { !it.isCompanionRadio }.address
        showShell(runtime)
        compose.runOnUiThread { shell.openLinkedPeer(node, LinkOrigin.InApp) }
        compose.waitUntil(TIMEOUT) { present(Tags.PEER_PAGE) }
        assertTrue(within(Tags.PEER_PAGE, Tags.APP_PAGE_LAYER))
        compose.waitUntil(TIMEOUT) { present(Tags.PEER_VERB_PING) }
        compose.onNodeWithTag(Tags.PEER_VERB_PING).performClick()
        compose.waitUntil(TIMEOUT) { present(Tags.PING_SHEET) }
        key(KeyEvent.KEYCODE_BACK)
        compose.waitUntil(TIMEOUT) { !present(Tags.PING_SHEET) }
        assertTrue(present(Tags.PEER_PAGE))
    }

    /** The core's session, with Set up answered by [result] instead of the device. */
    private class Answering(real: SetupSession, private val result: suspend () -> MobileSetupResult) : SetupSession by real {
        override suspend fun apply(draft: MobileSetupDraft): MobileSetupApplyOutcome = MobileSetupApplyOutcome(result(), draft)
    }

    private companion object {
        const val TIMEOUT = 30_000L
        const val ATTACH_TIMEOUT = 60_000L
        const val APPLY_TIMEOUT = 60_000L
        const val SETTLE_MS = 1_000L
        const val RALSTON = "Ralston Peak"
    }
}
