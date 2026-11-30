package com.voria.umsh.features

import androidx.activity.ComponentActivity
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.performSemanticsAction
import androidx.test.platform.app.InstrumentationRegistry
import com.voria.umsh.app.AppRoot
import com.voria.umsh.app.AppRuntime
import com.voria.umsh.app.FreshHostRule
import com.voria.umsh.app.HostState
import com.voria.umsh.app.ShotRule
import com.voria.umsh.app.ShotWindow
import com.voria.umsh.app.Tags
import com.voria.umsh.app.setRemoteDeviceReachable
import com.voria.umsh.app.stagedAir
import com.voria.umsh.core.MobileIdentity
import com.voria.umsh.core.UlcpManageCategory
import com.voria.umsh.services.preferences.OnboardingStep
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test

/**
 * Screenshots of `manage-device.svg` 1, 2, 8–10 for the build report, and
 * the undrawn Sensors, Statistics and GNSS pages, in the real app root
 * over the staged air. Off unless the run passes `-e shots <suffix>`, the
 * suffix naming the device's appearance. Board 2 waits out the MAC's
 * retries to an unreachable Tallac Ridge (about 40 s); board 10 needs a
 * tablet-sized display.
 */
class ManageDeviceShots {
    @get:Rule(order = 0) val shots = ShotRule()

    @get:Rule(order = 1) val fresh = FreshHostRule()

    @get:Rule(order = 2) val compose = createAndroidComposeRule<ComponentActivity>()

    private val context get() = InstrumentationRegistry.getInstrumentation().targetContext

    @Before
    fun onlyWhenAsked() = assumeTrue(shots.enabled)

    private fun shot(name: String) = shots.take(name, compose, SETTLE_MS, tree = true)

    private fun start(): AppRuntime {
        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.TIRAMISU) {
            InstrumentationRegistry.getInstrumentation().uiAutomation.grantRuntimePermission(context.packageName, android.Manifest.permission.POST_NOTIFICATIONS)
        }
        runBlocking {
            fresh.host.preferences.setFallbackScheme(true)
            fresh.host.preferences.setNotificationsAsked()
        }
        fresh.host.ensureRuntime(staging = true)
        val runtime = runBlocking {
            val ready = withTimeout(TIMEOUT) { fresh.host.state.first { it is HostState.Ready } } as HostState.Ready
            ready.runtime.setOnboarding(OnboardingStep.Done).await()
            withTimeout(TIMEOUT) { ready.runtime.radio.first { it?.carriesThisPhone == true && it.provisioning != null } }
            withTimeout(TIMEOUT) { ready.runtime.appState.first { state -> state?.peers?.any { it.address == TALLAC } == true } }
            ready.runtime
        }
        compose.setContent { AppRoot(fresh.host) }
        return runtime
    }

    private fun present(tag: String) = compose.onAllNodesWithTag(tag, useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty()

    private fun waitFor(tag: String, timeout: Long = TIMEOUT) = compose.waitUntil(timeout) { present(tag) }

    private fun openTallacManage() {
        waitFor(Tags.NAV_PEERS)
        compose.onAllNodesWithTag(Tags.NAV_PEERS)[0].performClick()
        waitFor(Tags.PEERS_LIST)
        compose.onNodeWithTag(Tags.PEERS_LIST).performScrollToNode(hasTestTag(Tags.peerRow(TALLAC)))
        compose.onNodeWithTag(Tags.peerRow(TALLAC)).performClick()
        waitFor(Tags.PEER_VERB_MANAGE)
        compose.onNodeWithTag(Tags.PEER_VERB_MANAGE).performClick()
        waitFor(Tags.MANAGE_CARD)
    }

    private fun openCategory(category: UlcpManageCategory) {
        compose.onNodeWithTag(Tags.manageCategory(category)).performScrollTo().performClick()
        waitFor(Tags.MANAGE_CATEGORY)
        compose.onNodeWithTag(Tags.MANAGE_REFRESH).performClick()
        compose.waitUntil(TIMEOUT) { present(Tags.MANAGE_REFRESH) && !present(Tags.MANAGE_CANCEL) }
    }

    /** Board 1: Tallac Ridge, its card read. */
    @Test
    fun board1ManageDevice() {
        start()
        openTallacManage()
        compose.waitUntil(TIMEOUT) { present(Tags.MANAGE_CARD_ASKED) && !present(Tags.MANAGE_CANCEL) }
        shot("manage-device-1")
    }

    /** Board 2: a device that never answered, unreachable, and no card. */
    @Test
    fun board2NoAnswer() {
        start()
        fresh.stagedAir.setRemoteDeviceReachable(false)
        openTallacManage()
        waitFor(Tags.MANAGE_DISMISS, UNREACHABLE_BUDGET_MS)
        shot("manage-device-2")
    }

    /** Board 8 and the undrawn read-only pages. */
    @Test
    fun board8PowerAndTheOtherReadings() {
        start()
        openTallacManage()
        listOf(
            UlcpManageCategory.POWER to "manage-device-8",
            UlcpManageCategory.SENSORS to "manage-sensors",
            UlcpManageCategory.STATISTICS to "manage-statistics",
            UlcpManageCategory.GNSS to "manage-gnss",
        ).forEach { (category, name) ->
            openCategory(category)
            shot(name)
            compose.onNodeWithTag(Tags.TOP_BAR_BACK).performClick()
            waitFor(Tags.MANAGE_CARD)
        }
    }

    /** Board 9: Enter DFU mode, the BLE method's range line, and the refusal under the button. */
    @Test
    fun board9EnterDfu() {
        start()
        openTallacManage()
        compose.onNodeWithTag(Tags.MANAGE_DFU).performScrollTo().performClick()
        waitFor(Tags.MANAGE_DFU_DIALOG)
        shot("manage-device-9")
        compose.onNodeWithTag(Tags.MANAGE_DFU_ENTER).performClick()
        waitFor(Tags.MANAGE_DFU_REFUSAL)
        shot("manage-device-9-refused")
    }

    /** Board 10: the companion's Manage device beside the Settings list (`-e window tablet`, or a tablet). */
    @Test
    fun board10Tablet() {
        shots.assumeWindow(ShotWindow.Tablet)
        start()
        waitFor(Tags.NAV_SETTINGS)
        compose.onAllNodesWithTag(Tags.NAV_SETTINGS)[0].performClick()
        compose.onNodeWithTag(Tags.SETTINGS_COMPANION_RADIO).performSemanticsAction(SemanticsActions.OnClick)
        waitFor(Tags.RADIO_DETAIL_MANAGE)
        compose.onNodeWithTag(Tags.RADIO_DETAIL_MANAGE).performScrollTo().performClick()
        compose.waitUntil(TIMEOUT) { present(Tags.MANAGE_CARD_ASKED) && !present(Tags.MANAGE_CANCEL) }
        shot("manage-device-10")
    }

    private companion object {
        const val TIMEOUT = 30_000L
        const val SETTLE_MS = 1_000L
        const val UNREACHABLE_BUDGET_MS = 120_000L

        val TALLAC = MobileIdentity.unlock(ByteArray(32) { 0x22 }).use { it.publicIdentity().canonicalAddress }
    }
}
