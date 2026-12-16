package com.voria.umsh.features

import android.Manifest
import android.content.ClipboardManager
import android.os.Build
import android.view.KeyEvent
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.state.ToggleableState
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.StateRestorationTester
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.performTextReplacement
import androidx.lifecycle.ViewModelStore
import androidx.lifecycle.ViewModelStoreOwner
import androidx.lifecycle.viewmodel.compose.LocalViewModelStoreOwner
import androidx.test.platform.app.InstrumentationRegistry
import com.voria.umsh.R
import com.voria.umsh.app.AppRuntime
import com.voria.umsh.app.Destination
import com.voria.umsh.app.FreshHostRule
import com.voria.umsh.app.HostState
import com.voria.umsh.app.LocalAppCoreHost
import com.voria.umsh.app.LocalAppRuntime
import com.voria.umsh.app.ShellState
import com.voria.umsh.app.Tags
import com.voria.umsh.app.TestUmshApplication
import com.voria.umsh.app.TestWindows
import com.voria.umsh.app.UmshKey
import com.voria.umsh.app.UmshShell
import com.voria.umsh.app.rememberShellState
import com.voria.umsh.app.stagedAir
import com.voria.umsh.core.MobileAppLifecycle
import com.voria.umsh.core.MobileSetupApplyOutcome
import com.voria.umsh.core.MobileSetupDraft
import com.voria.umsh.core.MobileSetupResult
import com.voria.umsh.core.MobileSetupSetting
import com.voria.umsh.designsystem.LocalWindowOverride
import com.voria.umsh.designsystem.UmshTheme
import com.voria.umsh.features.devicesetup.DeviceRow
import com.voria.umsh.features.devicesetup.SetupDeviceRow
import com.voria.umsh.features.devicesetup.SetupSession
import com.voria.umsh.features.remotemanagement.ManageTarget
import com.voria.umsh.services.location.LocationGrant
import com.voria.umsh.services.location.PhoneFix
import com.voria.umsh.services.radio.AdministeredSessions
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test

/**
 * Set up a device (`device-setup.svg`, §3.8) over the staged air's
 * administered devices: Ralston Peak forwards, Fallen Leaf does not. The
 * shell is drawn by the activity itself, so a recreation draws it again.
 */
class DeviceSetupTest {
    @get:Rule(order = 0) val fresh = FreshHostRule()

    @get:Rule(order = 1) val compose = createAndroidComposeRule<ComponentActivity>()

    private lateinit var shell: ShellState

    private val instrumentation get() = InstrumentationRegistry.getInstrumentation()
    private val context get() = instrumentation.targetContext
    private val application get() = context.applicationContext as TestUmshApplication
    private val location get() = application.testLocation

    @Before
    fun noNotificationAsk() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            instrumentation.uiAutomation.grantRuntimePermission(context.packageName, Manifest.permission.POST_NOTIFICATIONS)
        }
        runBlocking { fresh.host.preferences.setNotificationsAsked() }
    }

    private fun runtime(): AppRuntime = runBlocking {
        fresh.host.preferences.setFallbackScheme(true)
        fresh.host.ensureRuntime(staging = true)
        val ready = withTimeout(TIMEOUT) { fresh.host.state.first { it is HostState.Ready } } as HostState.Ready
        val runtime = ready.runtime
        withTimeout(TIMEOUT) { runtime.lifecycle.first { it is MobileAppLifecycle.Running } }
        withTimeout(TIMEOUT) { runtime.radio.first { it?.carriesThisPhone == true && it.provisioning != null } }
        withTimeout(TIMEOUT) { runtime.appState.first { it != null } }
        runtime
    }

    private fun content(runtime: AppRuntime, store: () -> ViewModelStoreOwner? = { null }): @Composable () -> Unit = {
        UmshTheme(fallbackScheme = true) {
            val owner = store() ?: checkNotNull(LocalViewModelStoreOwner.current)
            CompositionLocalProvider(
                LocalAppRuntime provides runtime,
                LocalAppCoreHost provides fresh.host,
                LocalWindowOverride provides TestWindows.Phone,
                LocalViewModelStoreOwner provides owner,
            ) {
                val state = rememberShellState()
                shell = state
                UmshShell(state)
            }
        }
    }

    /** Drawn by the activity itself, so a recreation can draw it again. */
    private fun show(runtime: AppRuntime) {
        compose.activityRule.scenario.onActivity { it.setContent(content = content(runtime)) }
        waitForTag(Tags.APP_NAV_DISPLAY)
    }

    private fun waitFor(timeout: Long = TIMEOUT, condition: () -> Boolean) = compose.waitUntil(timeout, condition)

    private fun present(tag: String) = compose.onAllNodesWithTag(tag, useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty()

    private fun waitForTag(tag: String, timeout: Long = TIMEOUT) = waitFor(timeout) { present(tag) }

    private fun shows(text: String) = compose.onAllNodes(hasText(text, substring = true), useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty()

    private fun text(id: Int, vararg args: Any) = context.getString(id, *args)

    private fun click(tag: String) {
        waitForTag(tag)
        // A top bar's action is in no scrolling list.
        runCatching { compose.onNodeWithTag(tag).performScrollTo() }
        compose.onNodeWithTag(tag).performClick()
    }

    /** The system Back key, as a person presses it. */
    private fun back() {
        compose.waitForIdle()
        instrumentation.sendKeyDownUpSync(KeyEvent.KEYCODE_BACK)
        compose.waitForIdle()
    }

    private fun linkOf(name: String): String = fresh.stagedAir.administeredDevices().first { it.name == name }.linkId

    private val openDrivers: Int get() = AdministeredSessions.open.value

    /** Settings › Set up a device: the goal chooser. */
    private fun openSetup() {
        compose.runOnUiThread { shell.select(Destination.Settings) }
        click(Tags.SETTINGS_SET_UP_DEVICE)
        waitForTag(Tags.SETUP_GOAL)
    }

    /** [goal], then [device] from the list. */
    private fun choose(goal: String, device: String) {
        click(goal)
        waitForTag(Tags.SETUP_LIST)
        click(Tags.setupRow(linkOf(device)))
    }

    private fun toForm(goal: String = Tags.SETUP_GOAL_REPEATER, device: String = RALSTON) {
        choose(goal, device)
        waitForTag(Tags.SETUP_FORM, ATTACH_TIMEOUT)
        waitForTag(Tags.SETUP_NAME)
    }

    private fun chips(): Int {
        var count = 0
        while (present(Tags.regionChip(count))) count++
        return count
    }

    private fun toggled(tag: String): ToggleableState? =
        compose.onAllNodesWithTag(tag).fetchSemanticsNodes().firstOrNull()?.config?.getOrNull(SemanticsProperties.ToggleableState)

    // --- The goals ------------------------------------------------------

    /**
     * Boards 1, 4–6: a repeater on Ralston Peak. The regions are filled in
     * from the phone's fix (granted), and Undo puts back what the device
     * held; Name, an administrator added; Set up; the result; Save to Peers
     * (the peer page shows it); Review all settings (Manage device over the
     * same session); Set up another device (the goal chooser, the driver
     * stopped).
     */
    @Test
    fun aRepeaterIsSetUpSavedReviewedAndAnotherBegun() {
        location.grant.value = LocationGrant.Precise
        location.readings.tryEmit(PhoneFix(BAY_LAT, BAY_LON, 50.0, approximate = false))
        val runtime = runtime()
        show(runtime)
        val before = openDrivers
        openSetup()
        assertTrue(present(Tags.SETUP_GOAL_TRACKER) && present(Tags.SETUP_GOAL_REPEATER) && present(Tags.SETUP_GOAL_CHANGE))
        toForm()
        assertEquals(before + 1, openDrivers)

        // Filled in from where the phone is, once; Undo restores the device's own list.
        waitForTag(Tags.SETUP_REGIONS_FILLED)
        val filled = chips()
        android.util.Log.i(TAG, "regions filled: $filled")
        assertTrue("regions filled in", filled > 0)
        click(Tags.SETUP_REGIONS_UNDO)
        waitFor { chips() == 0 }
        assertFalse(present(Tags.SETUP_REGIONS_FILLED))

        // Name and administrators.
        compose.onNodeWithTag(Tags.SETUP_NAME).performScrollTo().performTextReplacement(NAME)
        compose.onNodeWithTag(Tags.SETUP_THIS_PHONE).performScrollTo()
        assertEquals("this phone administers a repeater", ToggleableState.On, toggled(Tags.SETUP_THIS_PHONE))
        click(Tags.SETUP_THIS_PHONE)
        waitFor { toggled(Tags.SETUP_THIS_PHONE) == ToggleableState.Off }
        click(Tags.SETUP_THIS_PHONE)
        waitFor { toggled(Tags.SETUP_THIS_PHONE) == ToggleableState.On }
        click(Tags.SETUP_ADMIN_ADD)
        waitForTag(Tags.NODE_PICKER_LIST)
        val administrator = runtime.appState.value!!.peers.first { it.isSaved && it.offersTextMessages }.address
        compose.onNodeWithTag(Tags.NODE_PICKER_LIST).performScrollToNode(hasTestTag(Tags.nodePickerRow(administrator)))
        click(Tags.nodePickerRow(administrator))
        click(Tags.NODE_PICKER_ADD)
        waitForTag(Tags.setupAdmin(0))

        // Set up: the result replaces the form.
        click(Tags.SETUP_APPLY)
        waitForTag(Tags.SETUP_RESULT, APPLY_TIMEOUT)
        assertTrue(shows(text(R.string.setup_done_repeater)))
        assertTrue(shows(NAME))

        // Save to Peers: the peer page shows it.
        click(Tags.SETUP_SAVE_TO_PEERS)
        waitForTag(Tags.SETUP_SAVED)
        val address = runtime.appState.value!!.peers.first { it.isSaved && it.advertisedName == NAME }.address
        compose.runOnUiThread { shell.openPeer(address, null) }
        waitForTag(Tags.PEER_PAGE)
        waitFor { shows(NAME) }
        back()
        waitForTag(Tags.SETUP_RESULT)

        // Review all settings: Manage device over the same session.
        click(Tags.SETUP_REVIEW_ALL)
        waitForTag(Tags.MANAGE_CARD, APPLY_TIMEOUT)
        assertEquals(UmshKey.ManageDevice(ManageTarget.Setup, null), shell.appStack.last())
        waitFor(APPLY_TIMEOUT) { shows(NAME) }
        assertEquals("the same session", before + 1, openDrivers)
        back()
        waitForTag(Tags.SETUP_RESULT)

        // Set up another device: the goal chooser, and the device let go.
        click(Tags.SETUP_ANOTHER)
        waitForTag(Tags.SETUP_GOAL)
        waitFor { openDrivers == before }
        assertNull(runtime.setupDevice.value)

        // Done closes the flow.
        back()
        waitFor { shell.appStack.toList() == listOf(UmshKey.Shell) }
    }

    /** Location not granted: the regions are left as the device holds them. */
    @Test
    fun regionsAreNotFilledWithoutAGrant() {
        location.grant.value = LocationGrant.None
        location.readings.tryEmit(PhoneFix(BAY_LAT, BAY_LON, 50.0, approximate = false))
        show(runtime())
        openSetup()
        toForm()
        Thread.sleep(SETTLE_MS)
        compose.waitForIdle()
        assertFalse(present(Tags.SETUP_REGIONS_LOOKING))
        assertFalse(present(Tags.SETUP_REGIONS_FILLED))
        assertEquals(0, chips())
    }

    /** A tracker's form: no Forwarding, Routing regions or Administrators. */
    @Test
    fun aTrackersFormHasNoForwardingRegionsOrAdministrators() {
        val runtime = runtime()
        show(runtime)
        val before = openDrivers
        openSetup()
        toForm(Tags.SETUP_GOAL_TRACKER, FALLEN_LEAF)
        compose.onNodeWithTag(Tags.SETUP_GNSS).performScrollTo()
        assertTrue(present(Tags.SETUP_SHARE_LOCATION))
        assertTrue(present(Tags.SETUP_BEACON))
        assertFalse(present(Tags.MANAGE_REPEATER_MODE))
        assertFalse(present(Tags.SETUP_REGIONS))
        assertFalse(present(Tags.SETUP_THIS_PHONE))
        click(Tags.SETUP_APPLY)
        waitForTag(Tags.SETUP_RESULT, APPLY_TIMEOUT)
        assertTrue(shows(text(R.string.setup_done_tracker)))
        click(Tags.SETUP_DONE)
        waitFor { shell.appStack.toList() == listOf(UmshKey.Shell) }
        waitFor { openDrivers == before }
    }

    /** Fallen Leaf does not forward: as a repeater it returns to the list with its refusal. */
    @Test
    fun aNonForwardingDeviceIsRefusedAsARepeater() {
        val runtime = runtime()
        show(runtime)
        val before = openDrivers
        openSetup()
        choose(Tags.SETUP_GOAL_REPEATER, FALLEN_LEAF)
        waitForTag(Tags.SETUP_PROBLEM, ATTACH_TIMEOUT)
        assertTrue(shows(text(R.string.setup_refusal_cannot_forward)))
        assertTrue(present(Tags.SETUP_LIST))
        waitFor { openDrivers == before }
        assertNull(runtime.setupDevice.value)
    }

    /** Change a device's settings: Manage device over the session, with Save to Peers; Back lets it go. */
    @Test
    fun changingSettingsOpensManageDeviceWithSaveToPeers() {
        val runtime = runtime()
        show(runtime)
        val before = openDrivers
        openSetup()
        choose(Tags.SETUP_GOAL_CHANGE, RALSTON)
        waitForTag(Tags.MANAGE_CARD, ATTACH_TIMEOUT)
        assertEquals(UmshKey.ManageDevice(ManageTarget.Setup, null), shell.appStack.last())
        waitForTag(Tags.SETUP_SAVE_TO_PEERS, APPLY_TIMEOUT)
        click(Tags.SETUP_SAVE_TO_PEERS)
        waitFor { !present(Tags.SETUP_SAVE_TO_PEERS) }
        assertTrue(runtime.appState.value!!.peers.any { it.isSaved && it.advertisedName == RALSTON })
        back()
        waitForTag(Tags.SETUP_LIST)
        waitFor { openDrivers == before }
        assertNull(runtime.setupDevice.value)
    }

    /**
     * This phone's radio in the Bluetooth list (§3.13): listed, never
     * chosen, read with "This phone's radio" and its state, Unavailable.
     */
    @Test
    fun theCompanionRowIsListedButUnavailable() {
        var chosen = false
        compose.setContent {
            UmshTheme(fallbackScheme = true) {
                DeviceRow(
                    SetupDeviceRow("AA:BB:CC:DD:EE:FF", "T1000-E 4F2A", null, isCompanion = true, removable = false),
                    choosable = false,
                    connecting = false,
                    dimmed = false,
                    onChoose = { chosen = true },
                    onRemove = {},
                )
            }
        }
        val node = compose.onNodeWithTag(Tags.SETUP_COMPANION_ROW).fetchSemanticsNode()
        val words = node.config.getOrNull(SemanticsProperties.Text).orEmpty().map { it.text }
        assertEquals(listOf("T1000-E 4F2A", text(R.string.setup_this_phones_radio)), words)
        assertEquals(text(R.string.setup_row_unavailable), node.config.getOrNull(SemanticsProperties.StateDescription))
        assertTrue(node.config.contains(SemanticsProperties.Disabled))
        compose.onNodeWithTag(Tags.SETUP_COMPANION_ROW).performClick()
        assertFalse(chosen)
    }

    // --- Applying ---------------------------------------------------------

    /** While Set up writes, Back and Up are held; the result follows once it lands. */
    @Test
    fun backIsHeldWhileSetUpApplies() {
        val gate = CompletableDeferred<Unit>()
        application.setupSessionWrapper = { real -> Answering(real) { gate.await(); MobileSetupResult.Configured(false) } }
        show(runtime())
        openSetup()
        toForm()
        click(Tags.SETUP_APPLY)
        waitFor { !present(Tags.SETUP_APPLY) }
        back()
        assertTrue(present(Tags.SETUP_FORM))
        compose.onNodeWithTag(Tags.DIALOG_CLOSE).performClick()
        compose.waitForIdle()
        assertTrue(present(Tags.SETUP_FORM))
        gate.complete(Unit)
        waitForTag(Tags.SETUP_RESULT)
    }

    /** Board 7 over a faked outcome (D7): "Check the device", Copy details, and the form as it was. */
    @Test
    fun aSettingReadBackDifferentlyAsksToCheckTheDevice() {
        application.setupSessionWrapper = { real -> Answering(real) { MobileSetupResult.ReportedDifferently(MobileSetupSetting.POSITIONING) } }
        show(runtime())
        openSetup()
        toForm()
        compose.onNodeWithTag(Tags.SETUP_NAME).performTextReplacement(NAME)
        click(Tags.SETUP_APPLY)
        waitForTag(Tags.FAILURE_DIALOG)
        assertTrue(shows(text(R.string.setup_check_title)))
        assertTrue(shows(text(R.string.setup_differs_positioning)))
        assertTrue(shows(text(R.string.setup_check_body)))
        compose.onNodeWithTag(Tags.FAILURE_COPY_DETAILS).performClick()
        val copied = compose.runOnUiThread {
            context.getSystemService(ClipboardManager::class.java).primaryClip?.getItemAt(0)?.text?.toString()
        }
        assertTrue("copied: $copied", copied.orEmpty().contains("ReportedDifferently"))
        compose.onNodeWithTag(Tags.FAILURE_OK).performClick()
        waitFor { !present(Tags.FAILURE_DIALOG) }
        assertTrue(present(Tags.SETUP_FORM))
        assertTrue(shows(NAME))
    }

    // --- Leaving ----------------------------------------------------------

    /** Back from a connected device disconnects: the open-driver count returns to its prior value. */
    @Test
    fun backFromAConnectedDeviceStopsItsDriver() {
        val runtime = runtime()
        show(runtime)
        val before = openDrivers
        openSetup()
        toForm()
        assertEquals(before + 1, openDrivers)
        assertNotNull(runtime.setupDevice.value)
        back()
        waitForTag(Tags.SETUP_LIST)
        waitFor { openDrivers == before }
        assertNull(runtime.setupDevice.value)
        back()
        waitForTag(Tags.SETUP_GOAL)
    }

    /** A rotation during Connecting keeps the one attempt, which then reaches the form. */
    @Test
    fun aRotationDuringConnectingKeepsOneAttempt() {
        val gate = CompletableDeferred<Unit>()
        application.attachGate = gate
        val runtime = runtime()
        show(runtime)
        val before = openDrivers
        openSetup()
        choose(Tags.SETUP_GOAL_REPEATER, RALSTON)
        waitForTag(Tags.SETUP_CONNECTING)
        assertEquals(1, application.attachesStarted.get())
        // Connecting is said as it appears (§3.13).
        assertEquals(
            LiveRegionMode.Polite,
            compose.onNodeWithTag(Tags.SETUP_CONNECTING).fetchSemanticsNode().config.getOrNull(SemanticsProperties.LiveRegion),
        )

        compose.activityRule.scenario.recreate()
        show(runtime)
        waitForTag(Tags.SETUP_CONNECTING)
        assertEquals("one attempt", 1, application.attachesStarted.get())

        gate.complete(Unit)
        waitForTag(Tags.SETUP_FORM, ATTACH_TIMEOUT)
        assertEquals(1, application.attachesStarted.get())
        assertEquals(before + 1, openDrivers)
    }

    /**
     * Process death with Manage device open over the flow's device: the old
     * store cleared first (its flow lets the device go), the stacks come
     * back, Manage device pops itself and the flow opens at the goal
     * chooser, with nothing connected.
     */
    @Test
    fun processDeathReturnsToTheGoalChooser() {
        val runtime = runtime()
        val restoration = StateRestorationTester(compose)
        val old = object : ViewModelStoreOwner {
            override val viewModelStore = ViewModelStore()
        }
        var store: ViewModelStoreOwner = old
        restoration.setContent(content(runtime) { store })
        waitForTag(Tags.CONVERSATIONS_ROOT)
        val before = openDrivers
        openSetup()
        choose(Tags.SETUP_GOAL_CHANGE, RALSTON)
        waitForTag(Tags.MANAGE_CARD, ATTACH_TIMEOUT)
        assertEquals(before + 1, openDrivers)

        compose.runOnUiThread { old.viewModelStore.clear() }
        waitFor { openDrivers == before }
        val renewed = object : ViewModelStoreOwner {
            override val viewModelStore = ViewModelStore()
        }
        store = renewed
        restoration.emulateSavedInstanceStateRestore()
        waitFor { shell.appStack.toList() == listOf(UmshKey.Shell, UmshKey.DeviceSetup) }
        waitForTag(Tags.SETUP_GOAL)
        assertNull(runtime.setupDevice.value)
        assertEquals(before, openDrivers)
        compose.runOnUiThread { renewed.viewModelStore.clear() }
    }

    /** The core's session, with Set up answered by [result] instead of the device. */
    private class Answering(real: SetupSession, private val result: suspend () -> MobileSetupResult) : SetupSession by real {
        override suspend fun apply(draft: MobileSetupDraft): MobileSetupApplyOutcome = MobileSetupApplyOutcome(result(), draft)
    }

    private companion object {
        const val TAG = "DeviceSetupTest"
        const val TIMEOUT = 30_000L
        const val ATTACH_TIMEOUT = 60_000L
        const val APPLY_TIMEOUT = 60_000L
        const val SETTLE_MS = 2_000L
        const val RALSTON = "Ralston Peak"
        const val FALLEN_LEAF = "Fallen Leaf"
        const val NAME = "Echo Summit"
        const val BAY_LAT = 37.5119
        const val BAY_LON = -122.2495
    }
}
