package com.voria.umsh.features

import android.icu.text.NumberFormat
import android.text.format.Formatter
import androidx.activity.ComponentActivity
import androidx.compose.material3.adaptive.WindowAdaptiveInfo
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.test.SemanticsNodeInteraction
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertTextContains
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToNode
import androidx.lifecycle.Lifecycle
import androidx.test.platform.app.InstrumentationRegistry
import com.voria.umsh.R
import com.voria.umsh.app.AppRoot
import com.voria.umsh.app.AppRuntime
import com.voria.umsh.app.FreshHostRule
import com.voria.umsh.app.HostState
import com.voria.umsh.app.StorageSummary
import com.voria.umsh.app.LocalRegionService
import com.voria.umsh.app.TabletScreen
import com.voria.umsh.app.scrollToRow
import com.voria.umsh.app.Tags
import com.voria.umsh.app.TestUmshApplication
import com.voria.umsh.app.TestWindows
import com.voria.umsh.designsystem.LocalWindowOverride
import com.voria.umsh.designsystem.isolated
import com.voria.umsh.features.settings.WEBSITE
import com.voria.umsh.services.mobilecore.CoreLimits
import com.voria.umsh.services.preferences.OnboardingStep
import com.voria.umsh.services.regions.RegionDatabaseCopy
import com.voria.umsh.services.regions.RegionDatabaseSource
import com.voria.umsh.services.regions.RegionService
import com.voria.umsh.services.regions.RegionState
import java.io.ByteArrayInputStream
import java.io.File
import java.util.Locale
import java.util.UUID
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test

/**
 * The Settings pages of P4e (`settings.svg` 1–6, 8–9): Routing's reach and
 * its two warnings against the core's limits, Storage and Start over, the
 * Region database row, About and Open-source licenses, and the tablet's
 * detail pane.
 */
class SettingsPagesTest {
    @get:Rule(order = 0) val fresh = FreshHostRule()

    @get:Rule(order = 1) val compose = createAndroidComposeRule<ComponentActivity>()

    private val context get() = InstrumentationRegistry.getInstrumentation().targetContext
    private val application get() = context.applicationContext as TestUmshApplication
    private val limits = CoreLimits.record
    private val scopes = mutableListOf<CoroutineScope>()
    private val directories = mutableListOf<File>()

    @After
    fun stopScopes() {
        scopes.forEach { it.cancel() }
        directories.forEach { it.deleteRecursively() }
    }

    private fun start(
        staging: Boolean = false,
        window: WindowAdaptiveInfo = TestWindows.Phone,
        regions: RegionService? = null,
    ): AppRuntime {
        val runtime = runBlocking {
            fresh.host.preferences.setFallbackScheme(true)
            fresh.host.ensureRuntime(staging)
            val ready = withTimeout(TIMEOUT) { fresh.host.state.first { it is HostState.Ready } } as HostState.Ready
            ready.runtime.setOnboarding(OnboardingStep.Done).await()
            ready.runtime
        }
        compose.setContent {
            CompositionLocalProvider(LocalWindowOverride provides window) {
                if (regions != null) {
                    CompositionLocalProvider(LocalRegionService provides regions) { AppRoot(fresh.host) }
                } else {
                    AppRoot(fresh.host)
                }
            }
        }
        waitFor(Tags.NAV_SETTINGS)
        compose.onAllNodesWithTag(Tags.NAV_SETTINGS)[0].performClick()
        waitFor(Tags.SETTINGS_LIST)
        return runtime
    }

    private fun waitFor(tag: String) = compose.waitUntil("$tag shown", TIMEOUT) {
        compose.onAllNodesWithTag(tag).fetchSemanticsNodes().isNotEmpty()
    }

    private fun row(tag: String): SemanticsNodeInteraction = compose.scrollToRow(Tags.SETTINGS_LIST, tag)

    private fun number(value: Int) = NumberFormat.getIntegerInstance(Locale.getDefault()).format(value.toLong())

    private fun hops(value: Int): String =
        if (value == 0) context.getString(R.string.reach_direct) else context.resources.getQuantityString(R.plurals.reach_hops, value, number(value))

    /** Choose a reach and wait for it to be stored: the question, if any, follows the write. */
    private fun choose(runtime: AppRuntime, rowTag: String, hops: Int) {
        compose.onNodeWithTag(rowTag).performClick()
        compose.onNodeWithTag(Tags.routingOption(hops)).performScrollTo().performClick()
        val beacons = rowTag == Tags.ROUTING_BEACONS
        compose.waitUntil("$hops stored", TIMEOUT) {
            stored(runtime).let { if (beacons) it.beaconFloodHops else it.floodHops }.toInt() == hops
        }
        compose.waitForIdle()
    }

    private fun awaitQuestion() = compose.waitUntil("the reach question shown", TIMEOUT) {
        compose.onAllNodesWithTag(Tags.CONFIRM_DIALOG).fetchSemanticsNodes().isNotEmpty()
    }

    private fun stored(runtime: AppRuntime) = runBlocking { runtime.policy.first() }

    /** The message reach as stored; null follows the core's recommendation. */
    private fun storedMessageReach(runtime: AppRuntime): Int? = runBlocking {
        var raw: Int? = null
        runtime.setPolicy { raw = storedFloodHops }.await()
        raw
    }

    /**
     * Reach moves (boards 3–4); the defaults, the range and both thresholds
     * are the core's; each warning asks only when its reach crosses its
     * recommendation from at or below it; Cancel puts the earlier reach back.
     */
    @Test
    fun reachMovesAndAsksOnlyWhenCrossingTheRecommendation() {
        val runtime = start()
        val messages = limits.recommendedFloodHops.toInt()
        val beacons = limits.recommendedBeaconFloodHops.toInt()
        val max = limits.maxFloodHops.toInt()
        row(Tags.SETTINGS_ROUTING).performClick()
        waitFor(Tags.ROUTING_MESSAGES)

        // The defaults are the core's recommendations.
        compose.onNodeWithTag(Tags.ROUTING_MESSAGES).assertTextContains(hops(messages))
        compose.onNodeWithTag(Tags.ROUTING_BEACONS).assertTextContains(hops(beacons))

        // Never chosen: Cancel goes back to following the core's recommendation, not to pinning it.
        assertEquals(null, storedMessageReach(runtime))
        choose(runtime, Tags.ROUTING_MESSAGES, messages + 1)
        awaitQuestion()
        compose.onNodeWithTag(Tags.CONFIRM_CANCEL).performClick()
        compose.waitUntil("the reach forgotten", TIMEOUT) { storedMessageReach(runtime) == null }
        compose.onNodeWithTag(Tags.ROUTING_MESSAGES).assertTextContains(hops(messages))

        // The menus run to the core's maximum; messages start at 1, beacons at 0.
        compose.onNodeWithTag(Tags.ROUTING_MESSAGES).performClick()
        compose.onNodeWithTag(Tags.routingOption(max)).performScrollTo().assertIsDisplayed()
        assertTrue(compose.onAllNodesWithTag(Tags.routingOption(max + 1)).fetchSemanticsNodes().isEmpty())
        assertTrue(compose.onAllNodesWithTag(Tags.routingOption(0)).fetchSemanticsNodes().isEmpty())
        compose.onNodeWithTag(Tags.routingOption(1)).performScrollTo().performClick()
        compose.waitUntil(TIMEOUT) { stored(runtime).floodHops.toInt() == 1 }
        compose.onNodeWithTag(Tags.CONFIRM_DIALOG).assertDoesNotExist()

        // Below → above: asks, titled from the limit; Cancel restores 1.
        choose(runtime, Tags.ROUTING_MESSAGES, messages + 1)
        awaitQuestion()
        val messagesTitle = context.resources.getQuantityString(R.plurals.reach_warning_title, messages, number(messages))
        compose.onNode(hasText(messagesTitle)).assertIsDisplayed()
        compose.onNode(hasText(context.getString(R.string.reach_warning_messages, number(messages)))).assertIsDisplayed()
        compose.onNodeWithTag(Tags.CONFIRM_CANCEL).performClick()
        compose.waitUntil(TIMEOUT) { stored(runtime).floodHops.toInt() == 1 }
        compose.onNodeWithTag(Tags.ROUTING_MESSAGES).assertTextContains(hops(1))

        // At → above: asks; Continue keeps it.
        choose(runtime, Tags.ROUTING_MESSAGES, messages)
        compose.onNodeWithTag(Tags.CONFIRM_DIALOG).assertDoesNotExist()
        assertEquals(messages, storedMessageReach(runtime))
        choose(runtime, Tags.ROUTING_MESSAGES, messages + 1)
        awaitQuestion()
        compose.onNode(hasText(messagesTitle)).assertIsDisplayed()
        compose.onNodeWithTag(Tags.CONFIRM_ACTION).performClick()
        compose.waitUntil(TIMEOUT) { stored(runtime).floodHops.toInt() == messages + 1 }
        compose.onNodeWithTag(Tags.CONFIRM_DIALOG).assertDoesNotExist()

        // Above → further above: no question.
        choose(runtime, Tags.ROUTING_MESSAGES, max)
        compose.onNodeWithTag(Tags.CONFIRM_DIALOG).assertDoesNotExist()
        compose.waitUntil(TIMEOUT) { stored(runtime).floodHops.toInt() == max }

        // Beacons cross their own threshold (5), with their own body.
        choose(runtime, Tags.ROUTING_BEACONS, beacons + 1)
        awaitQuestion()
        val beaconsTitle = context.resources.getQuantityString(R.plurals.reach_warning_title, beacons, number(beacons))
        compose.onNode(hasText(beaconsTitle)).assertIsDisplayed()
        compose.onNode(hasText(context.resources.getQuantityString(R.plurals.reach_warning_beacons, beacons, number(beacons)))).assertIsDisplayed()
        compose.onNodeWithTag(Tags.CONFIRM_CANCEL).performClick()
        compose.waitUntil(TIMEOUT) { stored(runtime).beaconFloodHops.toInt() == beacons }
        compose.onNodeWithTag(Tags.ROUTING_BEACONS).assertTextContains(hops(beacons))

        // Zero is "Direct neighbors only", and asks nothing.
        choose(runtime, Tags.ROUTING_BEACONS, 0)
        compose.onNodeWithTag(Tags.CONFIRM_DIALOG).assertDoesNotExist()
        compose.waitUntil(TIMEOUT) { stored(runtime).beaconFloodHops.toInt() == 0 }
        compose.onNodeWithTag(Tags.ROUTING_BEACONS).assertTextContains(context.getString(R.string.reach_direct))
        // The core gets the stored reach.
        assertEquals(max, stored(runtime).floodHops.toInt())
    }

    /**
     * Storage (board 6): its two sizes, their total on the overview, and
     * Start over asked twice, ending at a first launch with the tile cache
     * cleared (P4-D13).
     */
    @Test
    fun storageShowsItsSizesAndStartsOverClearingTheTileCache() {
        start()
        // The store settles after its first writes; the overview reads its
        // figures each time it is shown, so it is shown again once it has.
        val summary = settledSummary()
        compose.activityRule.scenario.moveToState(Lifecycle.State.STARTED)
        compose.activityRule.scenario.moveToState(Lifecycle.State.RESUMED)
        val total = Formatter.formatShortFileSize(context, summary.contentBytes + summary.keyBytes)
        row(Tags.SETTINGS_STORAGE)
        compose.waitUntil("the overview shows $total", TIMEOUT) {
            compose.onAllNodes(hasTestTag(Tags.SETTINGS_STORAGE) and hasText(total)).fetchSemanticsNodes().isNotEmpty()
        }
        row(Tags.SETTINGS_STORAGE).performClick()
        waitFor(Tags.STORAGE_MESSAGES)
        compose.onNodeWithTag(Tags.STORAGE_MESSAGES).assertTextContains(Formatter.formatShortFileSize(context, summary.contentBytes))
        compose.onNodeWithTag(Tags.STORAGE_KEYS).assertTextContains(Formatter.formatShortFileSize(context, summary.keyBytes))

        compose.onNodeWithTag(Tags.STORAGE_START_OVER).performClick()
        compose.onNode(hasText(context.getString(R.string.start_over_title))).assertIsDisplayed()
        compose.onNodeWithTag(Tags.CONFIRM_ACTION).performClick()
        compose.onNode(hasText(context.getString(R.string.start_over_again_title))).assertIsDisplayed()
        assertEquals(0, application.tileCacheClears.get())
        compose.onNodeWithTag(Tags.CONFIRM_ACTION).performClick()

        compose.waitUntil(TIMEOUT) { fresh.host.state.value == HostState.NeedsFirstLaunch }
        assertEquals(1, application.tileCacheClears.get())
    }

    /** The figures once two reads a second apart agree. */
    private fun settledSummary(): StorageSummary = runBlocking {
        var last = fresh.host.storageSummary()
        withTimeout(TIMEOUT) {
            while (true) {
                delay(SETTLE_MS)
                val next = fresh.host.storageSummary()
                if (next == last) break
                last = next
            }
        }
        last
    }

    /** Cancel on either confirmation erases nothing. */
    @Test
    fun startOverCanceledErasesNothing() {
        start()
        row(Tags.SETTINGS_STORAGE).performClick()
        waitFor(Tags.STORAGE_START_OVER)
        compose.onNodeWithTag(Tags.STORAGE_START_OVER).performClick()
        compose.onNodeWithTag(Tags.CONFIRM_CANCEL).performClick()
        compose.onNodeWithTag(Tags.CONFIRM_DIALOG).assertDoesNotExist()
        compose.onNodeWithTag(Tags.STORAGE_START_OVER).performClick()
        compose.onNodeWithTag(Tags.CONFIRM_ACTION).performClick()
        compose.onNodeWithTag(Tags.CONFIRM_CANCEL).performClick()
        compose.onNodeWithTag(Tags.CONFIRM_DIALOG).assertDoesNotExist()
        // An erase flips the button off at once, and holds the store's lock
        // until it is done: the summary read after it waits for any erase.
        compose.onNodeWithTag(Tags.STORAGE_START_OVER).assertIsEnabled()
        runBlocking { delay(SETTLE_MS) }
        assertTrue(runBlocking { fresh.host.storageSummary() }.identityStored)
        assertTrue(fresh.host.state.value is HostState.Ready)
        assertEquals(0, application.tileCacheClears.get())
    }

    /** While staging is on, Storage shows its sizes and leaves Start over out (D16). */
    @Test
    fun stagingLeavesStartOverOut() {
        start(staging = true)
        row(Tags.SETTINGS_STORAGE).performClick()
        waitFor(Tags.STORAGE_KEYS)
        compose.onNodeWithTag(Tags.STORAGE_MESSAGES).assertIsDisplayed()
        compose.onNodeWithTag(Tags.STORAGE_START_OVER).assertDoesNotExist()
    }

    /** Region database (board 1): the fixture's release and count, as information only. */
    @Test
    fun theRegionDatabaseRowShowsTheFixturesReleaseAndCount() {
        val regions = application.regions
        regions.load()
        val ready = runBlocking { withTimeout(TIMEOUT) { regions.state.first { it !is RegionState.Loading } } } as RegionState.Ready
        start()
        val expected = context.resources.getQuantityString(R.plurals.region_database_detail, ready.regionCount, ready.datasetVersion, number(ready.regionCount))
        row(Tags.SETTINGS_REGION_DATABASE).assertTextContains(expected)
        assertTrue(ready.regionCount > 0)
    }

    /** A damaged file says it cannot be opened; a build without one says so. */
    @Test
    fun theRegionDatabaseRowSaysWhyItCannotOpen() {
        start(regions = service(stamp = "damaged-${UUID.randomUUID()}"))
        // Below the fold on a small screen (api31): scrolled to, as the sibling test does.
        row(Tags.SETTINGS_REGION_DATABASE)
        compose.waitUntil(TIMEOUT) {
            compose.onAllNodes(hasTestTag(Tags.SETTINGS_REGION_DATABASE) and hasText(context.getString(R.string.region_database_cannot_open)))
                .fetchSemanticsNodes().isNotEmpty()
        }
    }

    @Test
    fun theRegionDatabaseRowSaysWhenTheBuildCarriesNone() {
        start(regions = service(stamp = null))
        // Below the fold on a small screen (api31): scrolled to, as the sibling test does.
        row(Tags.SETTINGS_REGION_DATABASE)
        compose.waitUntil(TIMEOUT) {
            compose.onAllNodes(hasTestTag(Tags.SETTINGS_REGION_DATABASE) and hasText(context.getString(R.string.region_database_none)))
                .fetchSemanticsNodes().isNotEmpty()
        }
    }

    /** A region service over a source of the test's own: [stamp] null is a build with none; any other is a damaged file. */
    private fun service(stamp: String?): RegionService {
        val source = object : RegionDatabaseSource {
            override fun stamp(): String? = stamp

            override fun open() = ByteArrayInputStream(ByteArray(8192) { (it * 31).toByte() })
        }
        val directory = File(context.cacheDir, "test-run-regions-${UUID.randomUUID()}").also { directories += it }
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO).also { scopes += it }
        return RegionService(RegionDatabaseCopy(source, directory), scope)
    }

    /**
     * About (board 8) opens umsh.dev through the seam; Open-source licenses
     * lists the map's software, data and fonts, every source the region
     * database credits, and the Rust crates.
     */
    @Test
    fun aboutOpensTheWebsiteAndListsEveryLicense() {
        start()
        row(Tags.SETTINGS_ABOUT).performClick()
        waitFor(Tags.ABOUT_VERSION)
        compose.onNodeWithTag(Tags.ABOUT_VERSION).assertTextContains(isolated("0.1 (1)"))
        compose.onNodeWithTag(Tags.ABOUT_WEBSITE).performClick()
        assertEquals(listOf(WEBSITE), application.launches.webPages.toList())

        compose.onNodeWithTag(Tags.ABOUT_LICENSES).performClick()
        waitFor(Tags.LICENSES_LIST)
        val sources = runBlocking { application.regions.sources() }.map { it.name }
        assertTrue(sources.isNotEmpty())
        val expected = listOf(
            "MapLibre Native", "HarfBuzz", "OkHttp", "OpenStreetMap", "OpenFreeMap", "OpenMapTiles", "Noto fonts",
            context.getString(R.string.licenses_region_data),
        ) + sources + listOf(context.getString(R.string.licenses_rust_crates), "rusqlite", "MPL-2.0", "mozilla/uniffi-rs")
        expected.forEach { text ->
            compose.waitUntil(TIMEOUT) {
                runCatching {
                    compose.onNodeWithTag(Tags.LICENSES_LIST).performScrollToNode(hasText(text, substring = true))
                }.isSuccess
            }
            compose.onAllNodes(hasText(text, substring = true))[0].assertIsDisplayed()
        }
        // Back returns to About, in the same place.
        compose.onNodeWithTag(Tags.TOP_BAR_BACK).performClick()
        waitFor(Tags.ABOUT_PAGE)
    }

    /**
     * On a tablet (the screen at 1280 × 800 dp) each page opens in the
     * detail pane beside the overview, which stays (board 9).
     */
    @Test
    fun onATabletEachPageOpensBesideTheOverview() = TabletScreen.use {
        start(window = TestWindows.Tablet)
        for ((row, page) in listOf(
            Tags.SETTINGS_ROUTING to Tags.ROUTING_PAGE,
            Tags.SETTINGS_STORAGE to Tags.STORAGE_PAGE,
            Tags.SETTINGS_ABOUT to Tags.ABOUT_PAGE,
            Tags.SETTINGS_DIAGNOSTICS to Tags.DIAGNOSTICS_PAGE,
            Tags.SETTINGS_NOTIFICATIONS to Tags.NOTIFICATIONS_PAGE,
        )) {
            row(row).performClick()
            waitFor(page)
            compose.onNodeWithTag(page).assertIsDisplayed()
            compose.onNodeWithTag(Tags.SETTINGS_ROOT).assertIsDisplayed()
            // Beside its list a page has no Back.
            compose.onNodeWithTag(Tags.TOP_BAR_BACK).assertDoesNotExist()
        }
        // Licenses opens over About in the same pane, with Back to it.
        row(Tags.SETTINGS_ABOUT).performClick()
        compose.onNodeWithTag(Tags.ABOUT_LICENSES).performClick()
        waitFor(Tags.LICENSES_PAGE)
        compose.onNodeWithTag(Tags.SETTINGS_ROOT).assertIsDisplayed()
        compose.onNodeWithTag(Tags.TOP_BAR_BACK).performClick()
        waitFor(Tags.ABOUT_PAGE)
        compose.onNodeWithTag(Tags.SETTINGS_ROOT).assertIsDisplayed()
    }

    private companion object {
        const val TIMEOUT = 30_000L
        const val SETTLE_MS = 1_000L
    }
}
