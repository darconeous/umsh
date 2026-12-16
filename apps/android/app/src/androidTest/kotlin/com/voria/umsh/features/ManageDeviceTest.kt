package com.voria.umsh.features

import android.Manifest
import android.os.Build
import androidx.activity.ComponentActivity
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.remember
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.assert
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.test.platform.app.InstrumentationRegistry
import com.voria.umsh.R
import com.voria.umsh.app.AppRuntime
import com.voria.umsh.app.Destination
import com.voria.umsh.app.FreshHostRule
import com.voria.umsh.app.HeldRadio
import com.voria.umsh.app.HostState
import com.voria.umsh.app.LocalAppCoreHost
import com.voria.umsh.app.LocalAppRuntime
import com.voria.umsh.app.ShellState
import com.voria.umsh.app.Tags
import com.voria.umsh.app.TestWindows
import com.voria.umsh.app.UmshKey
import com.voria.umsh.app.UmshShell
import com.voria.umsh.app.rememberShellState
import com.voria.umsh.app.setRemoteDeviceReachable
import com.voria.umsh.app.stagedAir
import com.voria.umsh.core.MobileAppLifecycle
import com.voria.umsh.core.MobileIdentity
import com.voria.umsh.core.UlcpManageCategory
import com.voria.umsh.designsystem.LocalWindowOverride
import com.voria.umsh.designsystem.UmshTheme
import com.voria.umsh.features.remotemanagement.ManageTarget
import com.voria.umsh.features.remotemanagement.ManagedDeviceLease
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test

/**
 * Manage device (`manage-device.svg` 1, 2, 8–10; `radio-detail.svg` 1) over
 * the staged air: Tallac Ridge across the mesh, and the staged radio over
 * its own link. Each page holds a lease of its own on the device; a probe
 * lease of the test's own reads what the core says beside them.
 */
class ManageDeviceTest {
    @get:Rule(order = 0) val fresh = FreshHostRule()

    @get:Rule(order = 1) val compose = createAndroidComposeRule<ComponentActivity>()

    private lateinit var shell: ShellState

    private val context get() = InstrumentationRegistry.getInstrumentation().targetContext

    @Before
    fun noNotificationAsk() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            InstrumentationRegistry.getInstrumentation().uiAutomation.grantRuntimePermission(context.packageName, Manifest.permission.POST_NOTIFICATIONS)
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
        withTimeout(TIMEOUT) { runtime.appState.first { state -> state?.peers?.any { it.address == TALLAC } == true } }
        runtime
    }

    /** The shell; [before] arranges its stacks before it first composes, as a restore would. */
    private fun show(runtime: AppRuntime, before: (ShellState) -> Unit = {}) {
        compose.setContent {
            UmshTheme(fallbackScheme = true) {
                CompositionLocalProvider(
                    LocalAppRuntime provides runtime,
                    LocalAppCoreHost provides fresh.host,
                    LocalWindowOverride provides TestWindows.Phone,
                ) {
                    val state = rememberShellState()
                    remember(state) {
                        before(state)
                        true
                    }
                    shell = state
                    UmshShell(state)
                }
            }
        }
        compose.onNodeWithTag(Tags.CONVERSATIONS_ROOT).assertExists()
    }

    private fun waitFor(timeout: Long = TIMEOUT, condition: () -> Boolean) = try {
        compose.waitUntil(timeout, condition)
    } catch (timeout: androidx.compose.ui.test.ComposeTimeoutException) {
        // What was on screen, for the report.
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        instrumentation.uiAutomation.takeScreenshot()?.let { bitmap ->
            val directory = java.io.File(instrumentation.targetContext.getExternalFilesDir(null), "failures").apply { mkdirs() }
            java.io.File(directory, "${System.currentTimeMillis()}.png").outputStream().use { bitmap.compress(android.graphics.Bitmap.CompressFormat.PNG, 100, it) }
        }
        throw timeout
    }

    /** Unmerged: the card and the DFU warning merge their lines into one node for TalkBack. */
    private fun present(tag: String) = compose.onAllNodesWithTag(tag, useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty()

    private fun waitForTag(tag: String, timeout: Long = TIMEOUT) = waitFor(timeout) { present(tag) }

    private fun text(id: Int, vararg args: Any) = context.getString(id, *args)

    private fun textOf(tag: String): String =
        compose.onAllNodesWithTag(tag, useUnmergedTree = true).fetchSemanticsNodes().firstOrNull()
            ?.config?.getOrNull(SemanticsProperties.Text)?.joinToString { it.text }.orEmpty()

    private fun click(tag: String) {
        waitForTag(tag)
        compose.onNodeWithTag(tag).performScrollTo().performClick()
    }

    private fun probe(runtime: AppRuntime, target: ManageTarget): ManagedDeviceLease = runBlocking { runtime.openManagement(target).await() }

    private fun openTallac() {
        compose.runOnUiThread {
            shell.select(Destination.Peers)
            shell.openPeerFromList(TALLAC)
        }
        click(Tags.PEER_VERB_MANAGE)
        waitForTag(Tags.MANAGE_CARD)
    }

    /** Everything the strip says, from its unmerged texts. */
    private fun stripText(): String =
        compose.onAllNodes(androidx.compose.ui.test.hasAnyAncestor(androidx.compose.ui.test.hasTestTag(Tags.MANAGE_STRIP)), useUnmergedTree = true)
            .fetchSemanticsNodes().flatMap { it.config.getOrNull(SemanticsProperties.Text).orEmpty() }.joinToString(" ") { it.text }

    private fun shows(text: String) = compose.onAllNodes(hasText(text, substring = true)).fetchSemanticsNodes().isNotEmpty()

    /**
     * Across the mesh a page opens from what was last read and asks only
     * on Refresh: the card the probe read stays the cache's on opening,
     * the categories open unread, and Refresh asks. Board 1's rows: the
     * built categories the repeater reports, Neighbors, and Maintenance
     * (it restarts on command). Statistics' Reset counters and Restart ask
     * first in iOS's words. Leaving releases the page's lease.
     */
    @Test
    fun tallacRidgeOpensFromTheCacheAndAsksOnlyOnRefresh() {
        val runtime = runtime()
        val probe = probe(runtime, ManageTarget.Peer(TALLAC))
        runBlocking { withTimeout(TIMEOUT) { probe.loadCard().await() } }
        assertTrue("the first read asks", probe.view.value.record.cardIsFresh)
        probe.release()
        show(runtime)

        openTallac()
        val watch = probe(runtime, ManageTarget.Peer(TALLAC))
        assertEquals("page and probe", 2, runtime.openManagementLeases.value)
        waitFor { watch.view.value.card != null }
        Thread.sleep(QUIET_MS)
        assertFalse("opening asked nothing", watch.view.value.record.cardIsFresh)
        assertTrue(textOf(Tags.MANAGE_CARD_ASKED).isNotEmpty())
        assertEquals("Tallac Ridge", textOf(Tags.MANAGE_SUBTITLE))
        listOf(UlcpManageCategory.POWER, UlcpManageCategory.SENSORS, UlcpManageCategory.STATISTICS, UlcpManageCategory.GNSS).forEach {
            assertTrue("$it offered", present(Tags.manageCategory(it)))
        }
        assertTrue(present(Tags.MANAGE_NEIGHBORS))
        assertTrue(present(Tags.MANAGE_DFU) && present(Tags.MANAGE_RESTART))
        assertFalse("factory reset is Bluetooth's", present(Tags.MANAGE_FACTORY_RESET))

        compose.onNodeWithTag(Tags.MANAGE_REFRESH).performClick()
        waitFor { watch.view.value.record.cardIsFresh }

        // A category: unread on opening, read on Refresh.
        click(Tags.manageCategory(UlcpManageCategory.POWER))
        waitForTag(Tags.MANAGE_CATEGORY)
        assertEquals(text(R.string.manage_category_power), textOf(Tags.MANAGE_TITLE))
        assertEquals("Tallac Ridge", textOf(Tags.MANAGE_SUBTITLE))
        Thread.sleep(QUIET_MS)
        assertEquals(text(R.string.manage_not_read_yet), textOf(Tags.MANAGE_FRESHNESS))
        compose.onNodeWithTag(Tags.MANAGE_REFRESH).performClick()
        waitFor { textOf(Tags.MANAGE_FRESHNESS) == text(R.string.manage_read_just_now) }
        assertEquals(3, runtime.openManagementLeases.value)
        compose.runOnUiThread { shell.pop() }
        waitFor { runtime.openManagementLeases.value == 2 }

        // Statistics' Reset counters asks first, then zeroes them.
        click(Tags.manageCategory(UlcpManageCategory.STATISTICS))
        waitForTag(Tags.MANAGE_RESET_COUNTERS)
        compose.onNodeWithTag(Tags.MANAGE_REFRESH).performClick()
        waitFor { textOf(Tags.MANAGE_FRESHNESS) == text(R.string.manage_read_just_now) && !watch.view.value.busy }
        assertTrue((watch.view.value.readings[UlcpManageCategory.STATISTICS]?.properties?.statForwarded ?: 0u) > 0u)
        waitForTag(Tags.MANAGE_UPTIME)
        compose.onNodeWithTag(Tags.MANAGE_RESET_COUNTERS).performScrollTo().assertIsEnabled().performClick()
        waitForTag(Tags.CONFIRM_DIALOG)
        assertTrue(shows(text(R.string.manage_stats_reset_title)))
        assertTrue(shows(text(R.string.manage_stats_reset_body)))
        compose.onNodeWithTag(Tags.CONFIRM_ACTION).performClick()
        waitFor { watch.view.value.readings[UlcpManageCategory.STATISTICS]?.properties?.statForwarded == 0u && !watch.view.value.busy }
        assertFalse("no problem", present(Tags.MANAGE_DISMISS))
        compose.runOnUiThread { shell.pop() }
        waitFor { runtime.openManagementLeases.value == 2 }

        // Restart asks first, in iOS's words, and Cancel sends nothing.
        click(Tags.MANAGE_RESTART)
        waitForTag(Tags.CONFIRM_DIALOG)
        assertTrue(shows(text(R.string.manage_restart_title)))
        assertTrue(shows(text(R.string.manage_restart_body)))
        assertTrue(shows(text(R.string.manage_restart_confirm)))
        compose.onNodeWithTag(Tags.CONFIRM_CANCEL).performClick()
        waitFor { !present(Tags.CONFIRM_DIALOG) }
        assertFalse(watch.view.value.busy)

        // Leaving releases the page's lease; the probe's stays.
        compose.runOnUiThread { shell.pop() }
        waitFor { runtime.openManagementLeases.value == 1 }
        watch.release()
        assertEquals(0, runtime.openManagementLeases.value)
    }

    /**
     * Tallac Ridge is Jules's companion radio, and Jules is not connected
     * to it: the row under the card says both, and opens Jules's page on
     * the same stack. The staged radio is this phone's own, so it has none.
     */
    @Test
    fun theNodeADeviceIsTheCompanionRadioForOpensItsPage() {
        val runtime = runtime()
        show(runtime)
        openTallac()
        waitForTag(Tags.MANAGE_COMPANION_HOST)
        compose.onNodeWithTag(Tags.MANAGE_COMPANION_HOST).assert(hasText("Jules Whitaker"))
        assertEquals(text(R.string.manage_companion_detached), textOf(Tags.MANAGE_COMPANION_HOST_STATE))
        click(Tags.MANAGE_COMPANION_HOST)
        waitFor { (shell.stacks.getValue(Destination.Peers).last() as? UmshKey.PeerPage)?.address == JULES }

        compose.runOnUiThread {
            shell.select(Destination.Settings)
            shell.openManageDevice(ManageTarget.Radio(runtime.radio.value!!.linkId!!), Destination.Settings)
        }
        waitFor { textOf(Tags.MANAGE_CARD_ASKED).isNotEmpty() }
        assertFalse(present(Tags.MANAGE_COMPANION_HOST))
    }

    /**
     * Made unreachable, Refresh ends Unreachable in the strip, which its
     * close clears; Maintenance waits while the device is asked; Cancel while
     * waiting clears the strip at once; reachable again, a later Refresh
     * reads the device.
     */
    @Test
    fun anUnreachableDeviceSaysSoAndCancelClearsTheStrip() {
        val runtime = runtime()
        show(runtime)
        openTallac()
        val watch = probe(runtime, ManageTarget.Peer(TALLAC))
        waitFor { watch.view.value.card != null && !watch.view.value.busy }

        fresh.stagedAir.setRemoteDeviceReachable(false)
        compose.onNodeWithTag(Tags.MANAGE_REFRESH).performClick()
        waitForTag(Tags.MANAGE_CANCEL)
        assertTrue(shows(text(R.string.manage_waiting)))
        val started = System.currentTimeMillis()
        waitFor(UNREACHABLE_BUDGET_MS) { present(Tags.MANAGE_DISMISS) }
        android.util.Log.i(TAG, "unreachable after ${System.currentTimeMillis() - started} ms")
        assertTrue(shows(text(R.string.reason_unreachable)))
        compose.onNodeWithTag(Tags.MANAGE_DISMISS).performClick()
        waitFor { !present(Tags.MANAGE_STRIP) }

        compose.onNodeWithTag(Tags.MANAGE_REFRESH).performClick()
        waitForTag(Tags.MANAGE_CANCEL)
        listOf(Tags.MANAGE_DFU, Tags.MANAGE_RESTART).forEach { compose.onNodeWithTag(it).assertIsNotEnabled() }
        Thread.sleep(CANCEL_AFTER_MS)
        val canceledAt = System.currentTimeMillis()
        compose.onNodeWithTag(Tags.MANAGE_CANCEL).performClick()
        waitFor(CANCEL_BUDGET_MS) { !present(Tags.MANAGE_STRIP) }
        android.util.Log.i(TAG, "strip cleared ${System.currentTimeMillis() - canceledAt} ms after Cancel")
        waitFor { !watch.view.value.busy }
        listOf(Tags.MANAGE_DFU, Tags.MANAGE_RESTART).forEach { compose.onNodeWithTag(it).assertIsEnabled() }

        fresh.stagedAir.setRemoteDeviceReachable(true)
        val before = watch.view.value.cardAsOfMs ?: 0L
        compose.onNodeWithTag(Tags.MANAGE_REFRESH).performClick()
        waitFor { (watch.view.value.cardAsOfMs ?: 0L) > before && !watch.view.value.busy }
        assertFalse(present(Tags.MANAGE_STRIP))
        watch.release()
    }

    /**
     * DFU on Tallac Ridge (it restarts on command, and has no bootloader):
     * the refusal reads under the button, the dialog stays open, and the
     * page carries on once it is closed, its strip saying the same. The
     * dialog's lease goes with it.
     */
    @Test
    fun aRefusedDfuEntryStaysInTheDialogAndTheStrip() {
        val runtime = runtime()
        show(runtime)
        openTallac()
        click(Tags.MANAGE_DFU)
        waitForTag(Tags.MANAGE_DFU_DIALOG)
        assertEquals(2, runtime.openManagementLeases.value)
        // BLE DFU adds the range line.
        compose.onNodeWithTag(Tags.MANAGE_DFU_METHOD).performClick()
        compose.onNodeWithTag(Tags.manageDfuMode(com.voria.umsh.core.UlcpDfuMode.BLE)).performClick()
        waitForTag(Tags.MANAGE_DFU_BLE_RANGE)
        compose.onNodeWithTag(Tags.MANAGE_DFU_METHOD).performClick()
        compose.onNodeWithTag(Tags.manageDfuMode(com.voria.umsh.core.UlcpDfuMode.DEFAULT)).performClick()
        waitFor { !present(Tags.MANAGE_DFU_BLE_RANGE) }

        click(Tags.MANAGE_DFU_ENTER)
        waitForTag(Tags.MANAGE_DFU_REFUSAL)
        assertEquals(text(R.string.reason_dfu_unsupported), textOf(Tags.MANAGE_DFU_REFUSAL))
        assertTrue("the dialog stays open", present(Tags.MANAGE_DFU_DIALOG))
        compose.onNodeWithTag(Tags.MANAGE_DFU_ENTER).assertIsEnabled()

        compose.onNodeWithTag(Tags.DIALOG_CLOSE).performClick()
        waitFor { !present(Tags.MANAGE_DFU_DIALOG) }
        waitFor { runtime.openManagementLeases.value == 1 }
        assertFalse(present(Tags.MANAGE_DFU_ENTERED))
        // The refusal is the device's engine's, so the page's strip says it too, as on iOS.
        waitFor { stripText().contains(text(R.string.reason_dfu_unsupported)) }
        assertTrue(present(Tags.MANAGE_REFRESH))
        compose.onNodeWithTag(Tags.MANAGE_REFRESH).assertIsEnabled()
    }

    /**
     * The staged radio over its own link, from Radio Detail in Settings:
     * read on opening, its categories too, and no Maintenance (it does not
     * restart on command). Beside it, Tallac Ridge's page on Peers keeps
     * its own subtitle.
     */
    @Test
    fun theCompanionIsManagedOverItsLink() {
        val runtime = runtime()
        show(runtime)
        openTallac()
        val tallacSubtitle = textOf(Tags.MANAGE_SUBTITLE)

        compose.runOnUiThread {
            shell.select(Destination.Settings)
            shell.openDetail(Destination.Settings, UmshKey.RadioDetail)
        }
        click(Tags.RADIO_DETAIL_MANAGE)
        val linkId = runtime.radio.value!!.linkId!!
        waitFor { shell.stacks.getValue(Destination.Settings).last() == UmshKey.ManageDevice(ManageTarget.Radio(linkId), Destination.Settings) }
        waitForTag(Tags.MANAGE_CARD_ASKED)
        val radioSubtitle = textOf(Tags.MANAGE_SUBTITLE)
        assertNotEquals(tallacSubtitle, radioSubtitle)
        assertFalse("no Maintenance", present(Tags.MANAGE_RESTART) || present(Tags.MANAGE_DFU))
        assertTrue(present(Tags.manageCategory(UlcpManageCategory.POWER)))

        // Off the mesh a category asks once on opening.
        click(Tags.manageCategory(UlcpManageCategory.POWER))
        waitFor { textOf(Tags.MANAGE_FRESHNESS) == text(R.string.manage_read_just_now) }

        // Back on Peers, Tallac Ridge's page names Tallac Ridge.
        compose.runOnUiThread { shell.select(Destination.Peers) }
        waitFor { textOf(Tags.MANAGE_SUBTITLE) == tallacSubtitle }
    }

    /** The companion's Manage, on its peer page and Radio Detail, is dimmed while the radio is detached. */
    @Test
    fun theCompanionsManageWaitsForTheRadio() {
        val runtime = runtime()
        show(runtime)
        val radioPeer = runtime.appState.value!!.peers.first { it.isCompanionRadio }.address
        compose.runOnUiThread {
            shell.select(Destination.Settings)
            shell.openDetail(Destination.Settings, UmshKey.RadioDetail)
        }
        waitForTag(Tags.RADIO_DETAIL_MANAGE)
        compose.onNodeWithTag(Tags.RADIO_DETAIL_MANAGE).assertIsEnabled()
        compose.runOnUiThread { shell.openPeer(radioPeer, Destination.Settings) }
        waitForTag(Tags.PEER_VERB_MANAGE)
        compose.onNodeWithTag(Tags.PEER_VERB_MANAGE).assertIsEnabled()

        fresh.stagedAir.setLinkUp(false)
        waitFor { runCatching { compose.onNodeWithTag(Tags.PEER_VERB_MANAGE).assertIsNotEnabled() }.isSuccess }
        compose.runOnUiThread { shell.pop() }
        waitFor { runCatching { compose.onNodeWithTag(Tags.RADIO_DETAIL_MANAGE).assertIsNotEnabled() }.isSuccess }
        fresh.stagedAir.setLinkUp(true)
        waitFor { runCatching { compose.onNodeWithTag(Tags.RADIO_DETAIL_MANAGE).assertIsEnabled() }.isSuccess }
    }

    /**
     * The companion's pages restored after process death (§2.3): a new
     * runtime over the same store, shown before its core has said what
     * radio it has, keeps them, and the category reads over the link.
     */
    @Test
    fun theCompanionsPagesSurviveARestore() {
        val linkId = runtime().radio.value!!.linkId!!
        val runtime = runBlocking {
            fresh.host.shutdown()
            fresh.host.ensureRuntime(staging = true)
            (withTimeout(TIMEOUT) { fresh.host.state.first { it is HostState.Ready } } as HostState.Ready).runtime
        }
        android.util.Log.i(TAG, "restore: radio known at show ${runtime.radioKnown.value}, radio ${runtime.radio.value?.phase}")
        // Whatever the core has reported yet, the host's record names the radio from Ready on.
        assertEquals(HeldRadio.Held(linkId), runtime.heldRadio.value)
        val target = ManageTarget.Radio(linkId)
        val restored = listOf(
            UmshKey.SettingsRoot,
            UmshKey.RadioDetail,
            UmshKey.ManageDevice(target, Destination.Settings),
            UmshKey.ManageCategory(target, UlcpManageCategory.POWER, Destination.Settings),
        )
        show(runtime) { state -> state.stacks.getValue(Destination.Settings).addAll(restored.drop(1)) }
        compose.runOnUiThread { shell.select(Destination.Settings) }
        waitFor { textOf(Tags.MANAGE_FRESHNESS) == text(R.string.manage_read_just_now) }
        runBlocking { withTimeout(TIMEOUT) { runtime.radio.first { it?.linkId == linkId && it.carriesThisPhone } } }
        assertEquals(restored, shell.stacks.getValue(Destination.Settings).toList())
    }

    /**
     * A page on a radio other than the one held closes, with what is
     * above it, as stacks restored after the radio changed would hold it;
     * a page on a node stays.
     */
    @Test
    fun aPageOnAnotherRadioCloses() {
        val runtime = runtime()
        val stale = ManageTarget.Radio("another-radio")
        val node = UmshKey.ManageDevice(ManageTarget.Peer(TALLAC), Destination.Peers)
        show(runtime) { state ->
            state.stacks.getValue(Destination.Settings).addAll(
                listOf(UmshKey.RadioDetail, UmshKey.ManageDevice(stale, Destination.Settings), UmshKey.ManageCategory(stale, UlcpManageCategory.POWER, Destination.Settings)),
            )
            state.stacks.getValue(Destination.Peers).addAll(listOf(UmshKey.PeerPage(TALLAC, Destination.Peers), node))
        }
        waitFor { shell.stacks.getValue(Destination.Settings).toList() == listOf(UmshKey.SettingsRoot, UmshKey.RadioDetail) }
        assertEquals(node, shell.stacks.getValue(Destination.Peers).last())
    }

    private companion object {
        const val TAG = "ManageDeviceTest"
        const val TIMEOUT = 30_000L
        const val QUIET_MS = 3_000L

        /** The MAC's retry budget across the staged mesh (about 40 s on the host), and some. */
        const val UNREACHABLE_BUDGET_MS = 120_000L
        const val CANCEL_AFTER_MS = 300L
        const val CANCEL_BUDGET_MS = 5_000L

        fun address(seed: Int) = MobileIdentity.unlock(ByteArray(32) { seed.toByte() }).use { it.publicIdentity().canonicalAddress }

        val TALLAC = address(0x22)

        /** Whose companion radio Tallac Ridge is. */
        val JULES = address(0x44)
    }
}
