package com.voria.umsh.features

import android.Manifest
import android.graphics.Bitmap
import android.os.Build
import androidx.activity.ComponentActivity
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToNode
import androidx.test.platform.app.InstrumentationRegistry
import com.voria.umsh.app.AppRoot
import com.voria.umsh.app.AppRuntime
import com.voria.umsh.app.FreshHostRule
import com.voria.umsh.app.HostState
import com.voria.umsh.app.Tags
import com.voria.umsh.app.TestUmshApplication
import com.voria.umsh.app.scrollToRow
import com.voria.umsh.services.mobilecore.AppLog
import com.voria.umsh.services.mobilecore.CoreLimits
import com.voria.umsh.services.preferences.OnboardingStep
import com.voria.umsh.services.regions.RegionState
import java.io.File
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test

/**
 * Screenshots of `settings.svg` 1–7, 9 and 10, for the build report. Set up
 * a device arrives later, so boards 1, 2 and 10 are partial.
 * Board 10 needs the screen at tablet size (`wm size 2560x1600`,
 * `wm density 320`) and skips otherwise. Off unless the run passes
 * `-e shots <suffix>`; the suffix names the appearance the device is set
 * to. They land in the app's external files, under `shots/`.
 */
class SettingsShots {
    @get:Rule(order = 0) val fresh = FreshHostRule()

    @get:Rule(order = 1) val compose = createAndroidComposeRule<ComponentActivity>()

    private val suffix: String? get() = InstrumentationRegistry.getArguments().getString("shots")

    private val context get() = InstrumentationRegistry.getInstrumentation().targetContext

    @Before
    fun onlyWhenAsked() {
        assumeTrue(suffix != null)
        // Notifications as board 5 draws them: allowed, so no Turn on card.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            InstrumentationRegistry.getInstrumentation().uiAutomation
                .grantRuntimePermission(context.packageName, Manifest.permission.POST_NOTIFICATIONS)
        }
    }

    private fun shot(name: String) {
        compose.waitForIdle()
        Thread.sleep(SETTLE_MS)
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val bitmap = instrumentation.uiAutomation.takeScreenshot() ?: return
        val directory = File(instrumentation.targetContext.getExternalFilesDir(null), "shots").apply { mkdirs() }
        File(directory, "$name-$suffix.png").outputStream().use { bitmap.compress(Bitmap.CompressFormat.PNG, 100, it) }
    }

    /** The board's Juniper, the region database open, and Settings shown. */
    private fun start(staging: Boolean): AppRuntime {
        runBlocking { fresh.host.preferences.setFallbackScheme(true) }
        fresh.host.ensureRuntime(staging = staging)
        val runtime = runBlocking {
            val ready = withTimeout(TIMEOUT) { fresh.host.state.first { it is HostState.Ready } } as HostState.Ready
            ready.runtime.setOnboarding(OnboardingStep.Done).await()
            ready.runtime.saveName("Juniper").await()
            if (staging) withTimeout(TIMEOUT) { ready.runtime.radio.first { it?.carriesThisPhone == true } }
            val regions = (context.applicationContext as TestUmshApplication).regions
            regions.load()
            withTimeout(TIMEOUT) { regions.state.first { it !is RegionState.Loading } }
            ready.runtime
        }
        compose.setContent { AppRoot(fresh.host) }
        waitFor(Tags.NAV_SETTINGS)
        compose.onAllNodesWithTag(Tags.NAV_SETTINGS)[0].performClick()
        waitFor(Tags.SETTINGS_LIST)
        return runtime
    }

    private fun waitFor(tag: String) = compose.waitUntil(TIMEOUT) { compose.onAllNodesWithTag(tag).fetchSemanticsNodes().isNotEmpty() }

    private fun open(row: String, page: String) {
        compose.scrollToRow(Tags.SETTINGS_LIST, row).performClick()
        waitFor(page)
    }

    /** Boards 1–2: the overview, then its end, over the staged radio. */
    @Test
    fun overview() {
        start(staging = true)
        shot("settings-1")
        compose.onNodeWithTag(Tags.SETTINGS_LIST).performScrollToNode(hasTestTag(Tags.SETTINGS_ABOUT))
        shot("settings-2")
    }

    /** Boards 3–6 and 9: Routing, its warning, Notifications, Storage, About and Open-source licenses. */
    @Test
    fun pages() {
        start(staging = false)
        open(Tags.SETTINGS_ROUTING, Tags.ROUTING_MESSAGES)
        shot("settings-3")
        compose.onNodeWithTag(Tags.ROUTING_MESSAGES).performClick()
        compose.onNodeWithTag(Tags.routingOption(CoreLimits.record.recommendedFloodHops.toInt() + 1)).performScrollTo().performClick()
        waitFor(Tags.CONFIRM_DIALOG)
        shot("settings-4")
        compose.onNodeWithTag(Tags.CONFIRM_CANCEL).performClick()
        back()
        open(Tags.SETTINGS_NOTIFICATIONS, Tags.NOTIFICATIONS_PAGE)
        shot("settings-5")
        back()
        open(Tags.SETTINGS_STORAGE, Tags.STORAGE_START_OVER)
        shot("settings-6")
        back()
        open(Tags.SETTINGS_ABOUT, Tags.ABOUT_LICENSES)
        shot("settings-9")
        compose.onNodeWithTag(Tags.ABOUT_LICENSES).performClick()
        waitFor(Tags.LICENSES_LIST)
        shot("settings-licenses")
    }

    /** Board 7 as redrawn (P4-D14): Diagnostics over the staged radio, then its Errors filter. */
    @Test
    fun diagnostics() {
        AppLog.e("umsh.shots", "board 7: an error line")
        start(staging = true)
        open(Tags.SETTINGS_DIAGNOSTICS, Tags.DIAGNOSTICS_LIST)
        compose.waitUntil(TIMEOUT) { compose.onAllNodesWithTag(Tags.DIAGNOSTICS_ENTRY).fetchSemanticsNodes().isNotEmpty() }
        shot("settings-7")
        compose.onNodeWithTag(Tags.DIAGNOSTICS_LIST).performScrollToNode(hasTestTag(Tags.DIAGNOSTICS_ENTRY))
        shot("settings-7-log")
        compose.scrollToRow(Tags.DIAGNOSTICS_LIST, Tags.DIAGNOSTICS_FILTER_ERRORS).performClick()
        shot("settings-7-errors")
    }

    /** Board 10: Notifications beside the overview, on a 1280 × 800 dp screen. */
    @Test
    fun tablet() {
        assumeTrue(context.resources.configuration.screenWidthDp >= 840)
        start(staging = true)
        open(Tags.SETTINGS_NOTIFICATIONS, Tags.NOTIFICATIONS_PAGE)
        shot("settings-10")
    }

    private fun back() {
        compose.onNodeWithTag(Tags.TOP_BAR_BACK).performClick()
        waitFor(Tags.SETTINGS_LIST)
    }

    private companion object {
        const val TIMEOUT = 30_000L
        const val SETTLE_MS = 1_000L
    }
}
