package com.voria.umsh.features

import android.Manifest
import android.app.UiModeManager
import android.content.Intent
import android.content.pm.ActivityInfo
import android.os.Build
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.junit4.v2.createEmptyComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.test.core.app.ActivityScenario
import androidx.test.platform.app.InstrumentationRegistry
import com.voria.umsh.app.AppRuntime
import com.voria.umsh.app.FreshHostRule
import com.voria.umsh.app.HostState
import com.voria.umsh.app.MainActivity
import com.voria.umsh.app.Tags
import com.voria.umsh.features.map.MapDebug
import com.voria.umsh.features.map.MapRecency
import com.voria.umsh.features.map.MapTier
import com.voria.umsh.services.preferences.OnboardingStep
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test

/**
 * The Map tab in the real activity: filters across a restart, the map
 * view's lifecycle across tab switches and rotation, and a night-mode
 * switch while the map is open.
 */
class MapActivityTest {
    @get:Rule(order = 0) val fresh = FreshHostRule()

    @get:Rule(order = 1) val compose = createEmptyComposeRule()

    private val context get() = InstrumentationRegistry.getInstrumentation().targetContext

    /** Android's notification dialog would cover the activity: this test is not about it. */
    @Before
    fun noNotificationAsk() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            InstrumentationRegistry.getInstrumentation().uiAutomation.grantRuntimePermission(context.packageName, Manifest.permission.POST_NOTIFICATIONS)
        }
        runBlocking { fresh.host.preferences.setNotificationsAsked() }
    }

    private fun launch(): ActivityScenario<MainActivity> = ActivityScenario.launch(
        Intent(context, MainActivity::class.java).putExtra(MainActivity.EXTRA_STAGING, true),
    )

    private fun runtime(): AppRuntime = runBlocking {
        val ready = withTimeout(TIMEOUT) { fresh.host.state.first { it is HostState.Ready } } as HostState.Ready
        ready.runtime.setOnboarding(OnboardingStep.Done).await()
        withTimeout(TIMEOUT) { ready.runtime.radio.first { it?.position != null } }
        withTimeout(TIMEOUT) { ready.runtime.mapNodes.first { it != null && it.size >= STAGED_PINS } }
        ready.runtime
    }

    private fun waitFor(condition: () -> Boolean) = compose.waitUntil(TIMEOUT, condition)

    private fun present(tag: String) = compose.onAllNodesWithTag(tag).fetchSemanticsNodes().isNotEmpty()

    private fun waitForTag(tag: String) = waitFor { present(tag) }

    private fun landscape(scenario: ActivityScenario<MainActivity>): Boolean {
        var wider = false
        scenario.onActivity { activity ->
            val bounds = activity.windowManager.currentWindowMetrics.bounds
            wider = bounds.width() > bounds.height()
        }
        return wider
    }

    /** The window's own width, as the app's size class reads it, is 840 dp or more. */
    private fun expandedWindow(scenario: ActivityScenario<MainActivity>): Boolean {
        var expanded = false
        scenario.onActivity { activity ->
            val widthDp = activity.windowManager.currentWindowMetrics.bounds.width() / activity.resources.displayMetrics.density
            expanded = widthDp >= 840f
        }
        return expanded
    }

    private fun openMap() {
        waitForTag(Tags.NAV_MAP)
        compose.onAllNodesWithTag(Tags.NAV_MAP)[0].performClick()
        // Its list under it, or beside it from 840 dp wide (D24).
        compose.waitUntil(TIMEOUT) { present(Tags.MAP_SHEET) || present(Tags.MAP_SIDE_SHEET) }
    }

    private fun installed(): MapDebug.Installed? {
        var result: MapDebug.Installed? = null
        InstrumentationRegistry.getInstrumentation().runOnMainSync { result = MapDebug.probe?.installed() }
        return result
    }

    private fun selected(tag: String): Boolean =
        compose.onNodeWithTag(tag).fetchSemanticsNode().config.getOrNull(SemanticsProperties.Selected) == true

    @Test
    fun filtersSurviveARestart() {
        val first = launch()
        runtime()
        openMap()
        compose.onNodeWithTag(Tags.MAP_CHIP_SHOW).performClick()
        waitForTag(Tags.mapShowOption(MapTier.Favorites.name))
        compose.onNodeWithTag(Tags.mapShowOption(MapTier.Favorites.name)).performClick()
        compose.onNodeWithTag(Tags.MAP_CHIP_HEARD).performClick()
        waitForTag(Tags.mapHeardOption(MapRecency.Week.name))
        compose.onNodeWithTag(Tags.mapHeardOption(MapRecency.Week.name)).performClick()
        waitFor { runBlocking { fresh.host.preferences.mapFilters.first() }.recency == MapRecency.Week.stored }
        first.close()

        val again = launch()
        runtime()
        openMap()
        waitFor { selected(Tags.MAP_CHIP_SHOW) && selected(Tags.MAP_CHIP_HEARD) }
        val stored = runBlocking { fresh.host.preferences.mapFilters.first() }
        assertEquals(MapTier.Favorites.stored, stored.tier)
        again.close()
    }

    /** One map view while the Map tab shows, through a rotation; none once it does not. */
    @Test
    fun theLiveMapCounterFollowsTheTab() {
        val scenario = launch()
        runtime()
        openMap()
        waitFor { MapDebug.liveMaps == 1 }
        compose.onAllNodesWithTag(Tags.NAV_PEERS)[0].performClick()
        waitForTag(Tags.PEERS_ROOT)
        waitFor { MapDebug.liveMaps == 0 }
        openMap()
        waitFor { MapDebug.liveMaps == 1 }
        try {
            scenario.onActivity { it.requestedOrientation = ActivityInfo.SCREEN_ORIENTATION_LANDSCAPE }
            waitFor { installed()?.pins == STAGED_PINS }
            // A window 840 dp wide or more has the side sheet (`map.svg` 7), a narrower one the bottom sheet.
            waitFor { landscape(scenario) }
            val expected = if (expandedWindow(scenario)) Tags.MAP_SIDE_SHEET else Tags.MAP_SHEET
            waitFor { present(expected) }
            assertTrue(!present(if (expected == Tags.MAP_SHEET) Tags.MAP_SIDE_SHEET else Tags.MAP_SHEET))
            // The old view is gone, not merely hidden.
            waitFor { MapDebug.liveMaps == 1 }
            Thread.sleep(SETTLE_MS)
            assertEquals(1, MapDebug.liveMaps)
        } finally {
            scenario.onActivity { it.requestedOrientation = ActivityInfo.SCREEN_ORIENTATION_UNSPECIFIED }
        }
        waitForTag(Tags.NAV_PEERS)
        compose.onAllNodesWithTag(Tags.NAV_PEERS)[0].performClick()
        waitFor { MapDebug.liveMaps == 0 }
        scenario.close()
        assertEquals(0, MapDebug.liveMaps)
    }

    /** The style reloads in the other appearance and puts the pins and the selection back. */
    @Test
    fun nightModeKeepsThePinsAndTheSelection() {
        val modes = context.getSystemService(UiModeManager::class.java)
        val scenario = launch()
        val runtime = runtime()
        openMap()
        waitFor { installed()?.pins == STAGED_PINS }
        val maya = runtime.mapNodes.value!!.first { it.peer?.advertisedName == "Maya Ortiz" }
        compose.onNodeWithTag(Tags.mapRow(maya.key)).performClick()
        waitFor { installed()?.selectedKey == maya.key }
        val dark = (context.resources.configuration.uiMode and android.content.res.Configuration.UI_MODE_NIGHT_MASK) ==
            android.content.res.Configuration.UI_MODE_NIGHT_YES
        try {
            modes.setApplicationNightMode(if (dark) UiModeManager.MODE_NIGHT_NO else UiModeManager.MODE_NIGHT_YES)
            // A new view (the activity is recreated) or a reloaded style: either way, everything back.
            waitFor {
                val now = installed()
                now != null && now.pins == STAGED_PINS && now.selectedKey == maya.key && now.selectedImagePresent && now.radioMarker &&
                    now.pinImages >= STAGED_PINS
            }
            val rows = compose.onAllNodes(SemanticsMatcher("a map row") { it.config.getOrNull(SemanticsProperties.TestTag)?.startsWith("map_row/") == true })
                .fetchSemanticsNodes().sortedBy { it.boundsInRoot.top }
            assertTrue(rows.first().config[SemanticsProperties.TestTag].endsWith(maya.key))
        } finally {
            modes.setApplicationNightMode(UiModeManager.MODE_NIGHT_AUTO)
        }
        scenario.close()
    }

    private companion object {
        const val TIMEOUT = 30_000L
        const val SETTLE_MS = 1_500L
        const val STAGED_PINS = 7
    }
}
