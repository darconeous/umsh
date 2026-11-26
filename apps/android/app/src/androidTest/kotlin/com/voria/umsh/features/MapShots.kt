package com.voria.umsh.features

import android.graphics.Bitmap
import androidx.activity.ComponentActivity
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.test.platform.app.InstrumentationRegistry
import com.voria.umsh.R
import com.voria.umsh.app.AppRoot
import com.voria.umsh.app.AppRuntime
import com.voria.umsh.app.FreshHostRule
import com.voria.umsh.app.HostState
import com.voria.umsh.app.Tags
import com.voria.umsh.features.map.MapDebug
import com.voria.umsh.features.map.MapTier
import com.voria.umsh.models.Capabilities
import com.voria.umsh.services.preferences.OnboardingStep
import java.io.File
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test

/**
 * Screenshots of `map.svg` 1–3, 5 and 6, for the build report, on the
 * blank style (no tiles). Off unless the run passes `-e shots <suffix>`;
 * the suffix names the appearance the device is set to. They land in the
 * app's external files, under `shots/`.
 */
class MapShots {
    @get:Rule(order = 0) val fresh = FreshHostRule()

    @get:Rule(order = 1) val compose = createAndroidComposeRule<ComponentActivity>()

    private val suffix: String? get() = InstrumentationRegistry.getArguments().getString("shots")

    private val context get() = InstrumentationRegistry.getInstrumentation().targetContext

    @Before
    fun onlyWhenAsked() = assumeTrue(suffix != null)

    private fun shot(name: String) {
        compose.waitForIdle()
        Thread.sleep(SETTLE_MS)
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val bitmap = instrumentation.uiAutomation.takeScreenshot() ?: return
        val directory = File(instrumentation.targetContext.getExternalFilesDir(null), "shots").apply { mkdirs() }
        File(directory, "$name-$suffix.png").outputStream().use { bitmap.compress(Bitmap.CompressFormat.PNG, 100, it) }
    }

    private fun start(staging: Boolean): AppRuntime {
        runBlocking { fresh.host.preferences.setFallbackScheme(true) }
        fresh.host.ensureRuntime(staging = staging)
        val runtime = runBlocking {
            val ready = withTimeout(TIMEOUT) { fresh.host.state.first { it is HostState.Ready } } as HostState.Ready
            ready.runtime.setOnboarding(OnboardingStep.Done).await()
            if (staging) {
                withTimeout(TIMEOUT) { ready.runtime.radio.first { it?.position != null } }
                withTimeout(TIMEOUT) { ready.runtime.mapNodes.first { it != null && it.size >= STAGED_PINS } }
            }
            ready.runtime
        }
        compose.setContent { AppRoot(fresh.host) }
        return runtime
    }

    private fun waitFor(tag: String) = compose.waitUntil(TIMEOUT) { compose.onAllNodesWithTag(tag).fetchSemanticsNodes().isNotEmpty() }

    private fun pinsDrawn(count: Int) = compose.waitUntil(TIMEOUT) {
        var pins: Int? = null
        compose.runOnUiThread { pins = MapDebug.probe?.installed()?.pins }
        pins == count
    }

    private fun openMap() {
        waitFor(Tags.NAV_MAP)
        compose.onAllNodesWithTag(Tags.NAV_MAP)[0].performClick()
        waitFor(Tags.MAP_SHEET)
    }

    private fun expand() {
        val wanted = context.getString(R.string.map_sheet_expand)
        val action = compose.onNodeWithTag(Tags.MAP_SHEET_HEADER).fetchSemanticsNode()
            .config[SemanticsActions.CustomActions].first { it.label == wanted }
        compose.runOnUiThread { action.action() }
    }

    /** Boards 1–3: the map with its list at half, a selection, and the Capabilities menu. */
    @Test
    fun map() {
        val runtime = start(staging = true)
        openMap()
        pinsDrawn(STAGED_PINS)
        expand()
        shot("map-1")
        val dev = runtime.mapNodes.value!!.first { it.peer?.advertisedName == "Dev Raman" }
        compose.onNodeWithTag(Tags.mapRow(dev.key)).performClick()
        Thread.sleep(FLIGHT_MS)
        shot("map-2")
        compose.onNodeWithTag(Tags.MAP_CHIP_CAPABILITIES).performClick()
        waitFor(Tags.mapCapabilityOption(Capabilities.REPEATER))
        compose.onNodeWithTag(Tags.mapCapabilityOption(Capabilities.REPEATER)).performClick()
        shot("map-3")
    }

    /** Board 5: no node has a location, on the live core with no radio. */
    @Test
    fun mapNoLocations() {
        start(staging = false)
        openMap()
        waitFor(Tags.MAP_EMPTY_DISCOVER)
        shot("map-5")
    }

    /** Board 6: filters that hide every node. */
    @Test
    fun mapNothingMatches() {
        start(staging = true)
        openMap()
        pinsDrawn(STAGED_PINS)
        compose.onNodeWithTag(Tags.MAP_CHIP_SHOW).performClick()
        waitFor(Tags.mapShowOption(MapTier.Favorites.name))
        compose.onNodeWithTag(Tags.mapShowOption(MapTier.Favorites.name)).performClick()
        compose.onNodeWithTag(Tags.MAP_CHIP_CAPABILITIES).performClick()
        waitFor(Tags.mapCapabilityOption(Capabilities.REPEATER))
        compose.onNodeWithTag(Tags.mapCapabilityOption(Capabilities.REPEATER)).performClick()
        InstrumentationRegistry.getInstrumentation().sendKeyDownUpSync(android.view.KeyEvent.KEYCODE_BACK)
        waitFor(Tags.MAP_EMPTY_CLEAR)
        shot("map-6")
    }

    private companion object {
        const val TIMEOUT = 30_000L
        const val SETTLE_MS = 1_000L
        const val FLIGHT_MS = 1_000L
        const val STAGED_PINS = 7
    }
}
