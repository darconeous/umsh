package com.voria.umsh.features

import android.graphics.Bitmap
import androidx.activity.ComponentActivity
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextReplacement
import androidx.test.platform.app.InstrumentationRegistry
import com.voria.umsh.app.AppRoot
import com.voria.umsh.app.AppRuntime
import com.voria.umsh.app.FreshHostRule
import com.voria.umsh.app.HostState
import com.voria.umsh.app.Tags
import com.voria.umsh.app.TestUmshApplication
import com.voria.umsh.app.stagedAir
import com.voria.umsh.core.MobileSetupApplyOutcome
import com.voria.umsh.core.MobileSetupDraft
import com.voria.umsh.core.MobileSetupResult
import com.voria.umsh.core.MobileSetupSetting
import com.voria.umsh.features.devicesetup.SetupSession
import com.voria.umsh.services.location.LocationGrant
import com.voria.umsh.services.location.PhoneFix
import com.voria.umsh.services.preferences.OnboardingStep
import java.io.File
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test

/**
 * Screenshots of `device-setup.svg` 1–7 and `settings.svg` 1's Set up a
 * device row, in the real app root over the staged air. Off unless the run
 * passes `-e shots <suffix>`, the suffix naming the device's appearance.
 * Board 7 comes from a faked outcome (D7).
 */
class DeviceSetupShots {
    @get:Rule(order = 0) val fresh = FreshHostRule()

    @get:Rule(order = 1) val compose = createAndroidComposeRule<ComponentActivity>()

    private val suffix: String? get() = InstrumentationRegistry.getArguments().getString("shots")

    private val context get() = InstrumentationRegistry.getInstrumentation().targetContext
    private val application get() = context.applicationContext as TestUmshApplication

    @Before
    fun onlyWhenAsked() = assumeTrue(suffix != null)

    private fun shot(name: String) {
        compose.waitForIdle()
        Thread.sleep(SETTLE_MS)
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val bitmap = instrumentation.uiAutomation.takeScreenshot() ?: return
        val directory = File(instrumentation.targetContext.getExternalFilesDir(null), "shots").apply { mkdirs() }
        File(directory, "$name-$suffix.png").outputStream().use { bitmap.compress(Bitmap.CompressFormat.PNG, 100, it) }
        // The accessibility tree beside it, for the TalkBack check (the AVDs carry no TalkBack).
        androidx.test.uiautomator.UiDevice.getInstance(instrumentation).dumpWindowHierarchy(File(directory, "$name-$suffix.xml"))
    }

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
            withTimeout(TIMEOUT) { ready.runtime.appState.first { it != null } }
            ready.runtime
        }
        compose.setContent { AppRoot(fresh.host) }
        return runtime
    }

    private fun present(tag: String) = compose.onAllNodesWithTag(tag, useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty()

    private fun waitFor(tag: String, timeout: Long = TIMEOUT) = compose.waitUntil(timeout) { present(tag) }

    private fun click(tag: String) {
        waitFor(tag)
        // A top bar's action is in no scrolling list.
        runCatching { compose.onNodeWithTag(tag).performScrollTo() }
        compose.onNodeWithTag(tag).performClick()
    }

    private fun linkOf(name: String): String = fresh.stagedAir.administeredDevices().first { it.name == name }.linkId

    private fun openSetup() {
        waitFor(Tags.NAV_SETTINGS)
        compose.onAllNodesWithTag(Tags.NAV_SETTINGS)[0].performClick()
        waitFor(Tags.SETTINGS_SET_UP_DEVICE)
        shot("settings-1")
        click(Tags.SETTINGS_SET_UP_DEVICE)
        waitFor(Tags.SETUP_GOAL)
    }

    /** Boards 1–6 in order, with the regions filled from a phone in the Bay Area, and settings.svg 1. */
    @Test
    fun boards1To6() {
        application.testLocation.grant.value = LocationGrant.Precise
        application.testLocation.readings.tryEmit(PhoneFix(BAY_LAT, BAY_LON, 50.0, approximate = false))
        val gate = CompletableDeferred<Unit>()
        application.attachGate = gate
        start()
        openSetup()
        shot("device-setup-1")
        click(Tags.SETUP_GOAL_REPEATER)
        waitFor(Tags.SETUP_LIST)
        shot("device-setup-2")
        click(Tags.setupRow(linkOf(RALSTON)))
        waitFor(Tags.SETUP_CONNECTING)
        shot("device-setup-3")
        gate.complete(Unit)
        waitFor(Tags.SETUP_FORM, ATTACH_TIMEOUT)
        waitFor(Tags.SETUP_REGIONS_FILLED)
        compose.onNodeWithTag(Tags.SETUP_NAME).performTextReplacement(NAME)
        compose.waitForIdle()
        shot("device-setup-4")
        compose.onNodeWithTag(Tags.SETUP_THIS_PHONE).performScrollTo()
        shot("device-setup-5")
        click(Tags.SETUP_APPLY)
        waitFor(Tags.SETUP_RESULT, APPLY_TIMEOUT)
        shot("device-setup-6")
    }

    /** Board 7: a setting read back differently, over a faked outcome. */
    @Test
    fun board7CheckTheDevice() {
        application.setupSessionWrapper = { real -> Answering(real) }
        start()
        openSetup()
        click(Tags.SETUP_GOAL_REPEATER)
        waitFor(Tags.SETUP_LIST)
        click(Tags.setupRow(linkOf(RALSTON)))
        waitFor(Tags.SETUP_FORM, ATTACH_TIMEOUT)
        compose.onNodeWithTag(Tags.SETUP_NAME).performTextReplacement(NAME)
        click(Tags.SETUP_APPLY)
        waitFor(Tags.FAILURE_DIALOG)
        shot("device-setup-7")
    }

    /** Change a device's settings: Manage device over the session, with Save to Peers (board 3's note). */
    @Test
    fun changeSettingsManageDevice() {
        start()
        openSetup()
        click(Tags.SETUP_GOAL_CHANGE)
        waitFor(Tags.SETUP_LIST)
        click(Tags.setupRow(linkOf(RALSTON)))
        waitFor(Tags.MANAGE_CARD, ATTACH_TIMEOUT)
        waitFor(Tags.SETUP_SAVE_TO_PEERS, APPLY_TIMEOUT)
        compose.onNodeWithTag(Tags.SETUP_SAVE_TO_PEERS).performScrollTo()
        shot("device-setup-manage")
    }

    private class Answering(real: SetupSession) : SetupSession by real {
        override suspend fun apply(draft: MobileSetupDraft): MobileSetupApplyOutcome =
            MobileSetupApplyOutcome(MobileSetupResult.ReportedDifferently(MobileSetupSetting.POSITIONING), draft)
    }

    private companion object {
        const val TIMEOUT = 30_000L
        const val ATTACH_TIMEOUT = 60_000L
        const val APPLY_TIMEOUT = 60_000L
        const val SETTLE_MS = 1_000L
        const val RALSTON = "Ralston Peak"
        const val NAME = "Spencer Butte"
        const val BAY_LAT = 37.5119
        const val BAY_LON = -122.2495
    }
}
