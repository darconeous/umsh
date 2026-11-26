package com.voria.umsh.features

import android.graphics.Bitmap
import android.graphics.Color as AndroidColor
import androidx.activity.ComponentActivity
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsNode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.click
import androidx.compose.ui.test.hasAnyAncestor
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.text.TextMeasurer
import androidx.compose.ui.text.font.createFontFamilyResolver
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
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
import com.voria.umsh.core.MobileAppLifecycle
import com.voria.umsh.designsystem.FixedColors
import com.voria.umsh.designsystem.LocalWindowOverride
import com.voria.umsh.designsystem.PeerAvatar
import com.voria.umsh.designsystem.UmshTheme
import com.voria.umsh.designsystem.capabilityLabelRes
import com.voria.umsh.features.map.LatLon
import com.voria.umsh.features.map.MapDebug
import com.voria.umsh.features.map.MapFilters
import com.voria.umsh.features.map.MapNaming
import com.voria.umsh.features.map.MapNodes
import com.voria.umsh.features.map.MapRecency
import com.voria.umsh.features.map.MapTier
import com.voria.umsh.features.map.OPENSTREETMAP_URL
import com.voria.umsh.features.map.PinBitmaps
import com.voria.umsh.features.map.PinColors
import com.voria.umsh.features.map.PinSpec
import com.voria.umsh.features.map.label
import com.voria.umsh.models.Capabilities
import com.voria.umsh.models.DisplayNames
import com.voria.umsh.models.MapNode
import com.voria.umsh.services.format.AndroidCollation
import com.voria.umsh.services.preferences.OnboardingStep
import java.util.Locale
import kotlin.math.abs
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test

/**
 * The Map tab (`map.svg` 1–3, 5–6) over the staging core, on the blank
 * style with every tile request refused: the list, the chips, selection
 * and the camera, the sheet, the empty states, and what the debug probe
 * reads of the map view.
 */
class MapTest {
    @get:Rule(order = 0) val fresh = FreshHostRule()

    @get:Rule(order = 1) val compose = createAndroidComposeRule<ComponentActivity>()

    private lateinit var shell: ShellState

    private val context get() = InstrumentationRegistry.getInstrumentation().targetContext

    private val app get() = context.applicationContext as TestUmshApplication

    private val names: DisplayNames
        get() = DisplayNames(
            context.getString(R.string.unnamed_node),
            context.getString(R.string.companion_radio),
            context.getString(R.string.channel_private),
            context.getString(R.string.channel_public),
            context.getString(R.string.channel_emergency),
        )

    private val naming get() = MapNaming(names, context.getString(R.string.repeater_hint_row))

    private fun runtime(staging: Boolean = true): AppRuntime = runBlocking {
        fresh.host.preferences.setFallbackScheme(true)
        fresh.host.ensureRuntime(staging = staging)
        val ready = withTimeout(TIMEOUT) { fresh.host.state.first { it is HostState.Ready } } as HostState.Ready
        val runtime = ready.runtime
        runtime.setOnboarding(OnboardingStep.Done).await()
        withTimeout(TIMEOUT) { runtime.lifecycle.first { it is MobileAppLifecycle.Running } }
        if (staging) {
            withTimeout(TIMEOUT) { runtime.radio.first { it?.position != null } }
            withTimeout(TIMEOUT) { runtime.mapNodes.first { it != null && it.size >= STAGED_PINS } }
        }
        runtime
    }

    private fun show(runtime: AppRuntime) {
        compose.setContent {
            UmshTheme(fallbackScheme = true) {
                CompositionLocalProvider(
                    LocalAppRuntime provides runtime,
                    LocalAppCoreHost provides fresh.host,
                    LocalWindowOverride provides TestWindows.Phone,
                ) {
                    val state = rememberShellState()
                    shell = state
                    UmshShell(state)
                }
            }
        }
        compose.waitUntil(TIMEOUT) { present(Tags.NAV_MAP) }
    }

    private fun openMap() {
        compose.onAllNodesWithTag(Tags.NAV_MAP)[0].performClick()
        waitForTag(Tags.MAP_SHEET)
    }

    private fun waitFor(condition: () -> Boolean) = compose.waitUntil(TIMEOUT, condition)

    private fun present(tag: String) = compose.onAllNodesWithTag(tag).fetchSemanticsNodes().isNotEmpty()

    private fun waitForTag(tag: String) = waitFor { present(tag) }

    private fun <T> onMain(read: () -> T): T {
        var result: T? = null
        compose.runOnUiThread { result = read() }
        @Suppress("UNCHECKED_CAST")
        return result as T
    }

    /** The probe once its style holds the scene: what every map check reads. */
    private fun installedProbe(pins: Int): MapDebug.Probe {
        waitFor { onMain { MapDebug.probe?.installed()?.pins } == pins }
        return onMain { MapDebug.probe }!!
    }

    /** The rows shown, top to bottom, by key. */
    private fun rowsInOrder(): List<String> = compose
        .onAllNodes(SemanticsMatcher("a map row") { it.config.getOrNull(SemanticsProperties.TestTag)?.startsWith("map_row/") == true })
        .fetchSemanticsNodes()
        .sortedBy { it.boundsInRoot.top }
        .map { it.config[SemanticsProperties.TestTag].removePrefix("map_row/") }

    /** The rows on screen are the start of [all]: a small screen shows only some. */
    private fun showsStartOf(all: List<String>): Boolean {
        val onScreen = rowsInOrder()
        return onScreen.isNotEmpty() && onScreen == all.take(onScreen.size)
    }

    private fun scrollToRow(key: String) {
        compose.onNodeWithTag(Tags.MAP_LIST).performScrollToNode(hasTestTag(Tags.mapRow(key)))
    }

    private fun rowTexts(key: String): List<String> = compose
        .onAllNodes(hasTestTag(Tags.mapRow(key)) or hasAnyAncestor(hasTestTag(Tags.mapRow(key))), useUnmergedTree = true)
        .fetchSemanticsNodes().flatMap { node -> node.config.getOrNull(SemanticsProperties.Text).orEmpty().map { it.text } }

    private fun chipDescription(tag: String): String =
        compose.onNodeWithTag(tag).fetchSemanticsNode().config[SemanticsProperties.ContentDescription].single()

    private fun chipSelected(tag: String): Boolean =
        compose.onNodeWithTag(tag).fetchSemanticsNode().config.getOrNull(SemanticsProperties.Selected) == true

    /** What the filters admit, nearest the radio first, as the list orders them. */
    private fun expected(runtime: AppRuntime, filters: MapFilters = MapFilters.DEFAULT): List<String> {
        val now = runtime.now.value.toEpochMilli()
        val fix = runtime.radio.value!!.position!!
        val shown = runtime.mapNodes.value!!.filter { filters.passes(it, now) }
        return MapNodes.ordered(shown, LatLon(fix.latitude, fix.longitude), naming, AndroidCollation(Locale.getDefault())).map { it.key }
    }

    private fun node(runtime: AppRuntime, name: String): MapNode = runtime.mapNodes.value!!.first { it.peer?.advertisedName == name }

    /**
     * Runs the header's Expand or Collapse as TalkBack would: from the one
     * node that merges the header, so it says the count and holds the actions.
     */
    private fun sheetAction(label: Int) {
        val wanted = context.getString(label)
        val header = compose.onNodeWithTag(Tags.MAP_SHEET_HEADER).fetchSemanticsNode()
        assertTrue("the header is one merged item", header.config.isMergingSemanticsOfDescendants)
        assertTrue("the header says the count", header.config.getOrNull(SemanticsProperties.Text).orEmpty().isNotEmpty())
        val action = header.config[SemanticsActions.CustomActions].first { it.label == wanted }
        compose.runOnUiThread { action.action() }
    }

    /** The traversal group [tag] sits in for TalkBack (itself, if it is one), and that group's index in its own group. */
    private fun traversalGroup(tag: String): Pair<SemanticsNode, Float> {
        var node: SemanticsNode? = compose.onNodeWithTag(tag, useUnmergedTree = true).fetchSemanticsNode()
        while (node != null && node.config.getOrNull(SemanticsProperties.IsTraversalGroup) != true) node = node.parent
        checkNotNull(node) { "$tag is in no traversal group" }
        return node to (node.config.getOrNull(SemanticsProperties.TraversalIndex) ?: 0f)
    }

    /** The sheet's height over the map's. */
    private fun sheetShare(): Float {
        val sheet = compose.onNodeWithTag(Tags.MAP_SHEET).fetchSemanticsNode().boundsInRoot
        val map = compose.onNodeWithTag(Tags.MAP_SURFACE).fetchSemanticsNode().boundsInRoot
        return sheet.height / map.height
    }

    private fun waitForShare(share: Float) = waitFor { abs(sheetShare() - share) < 0.02f }

    /**
     * The tall detent: 0.88 of the map, or, on a short screen, as high as
     * it goes with the attribution still above it.
     */
    private fun isTall(): Boolean {
        if (abs(sheetShare() - TALL) < 0.02f) return true
        val sheet = compose.onNodeWithTag(Tags.MAP_SHEET).fetchSemanticsNode().boundsInRoot
        val attribution = compose.onNodeWithTag(Tags.MAP_ATTRIBUTION).fetchSemanticsNode().boundsInRoot
        val gap = sheet.top - attribution.bottom
        return sheetShare() < TALL && gap >= 0 && gap < with(compose.density) { OVERLAY_GAPS.toPx() }
    }

    private fun choose(chip: String, option: String) {
        compose.onNodeWithTag(chip).performClick()
        waitForTag(option)
        compose.onNodeWithTag(option).performClick()
    }

    @Test
    fun theStagedNodesAreListedNearestFirstWithThisRadio() {
        val refusedBefore = app.mapNetwork.refused
        val runtime = runtime()
        show(runtime)
        openMap()
        val all = expected(runtime)
        assertEquals(STAGED_PINS, all.size)
        sheetAction(R.string.map_sheet_expand)
        sheetAction(R.string.map_sheet_expand)
        waitFor { showsStartOf(all) }

        val heard = context.getString(R.string.map_subtitle_heard, "")
        for (node in runtime.mapNodes.value!!) {
            scrollToRow(node.key)
            val texts = rowTexts(node.key)
            assertTrue("${node.key}: $texts", naming.title(node) in texts)
            assertTrue("${node.key}: $texts", texts.any { it.startsWith(heard) })
        }
        val count = context.resources.getQuantityString(R.plurals.map_nodes_count, all.size, all.size)
        compose.onNodeWithTag(Tags.MAP_SHEET_HEADER).assertIsDisplayed()
        assertTrue(rowTextsOf(Tags.MAP_SHEET_HEADER).contains(count))

        val installed = installedProbe(all.size).let { probe -> onMain { probe.installed() } }
        assertTrue("This radio", installed.radioMarker)
        assertEquals(all.size, installed.pinImages)
        assertEquals(0, app.mapNetwork.refused - refusedBefore)
    }

    private fun rowTextsOf(tag: String): List<String> = compose
        .onAllNodes(hasTestTag(tag) or hasAnyAncestor(hasTestTag(tag)), useUnmergedTree = true)
        .fetchSemanticsNodes().flatMap { node -> node.config.getOrNull(SemanticsProperties.Text).orEmpty().map { it.text } }

    @Test
    fun eachChipFiltersFillsAndShowsItsValue() {
        val runtime = runtime()
        show(runtime)
        openMap()
        sheetAction(R.string.map_sheet_expand)
        sheetAction(R.string.map_sheet_expand)
        waitFor { showsStartOf(expected(runtime)) }
        for (tag in listOf(Tags.MAP_CHIP_SHOW, Tags.MAP_CHIP_HEARD, Tags.MAP_CHIP_CAPABILITIES)) {
            assertTrue(tag, !chipSelected(tag))
        }

        choose(Tags.MAP_CHIP_SHOW, Tags.mapShowOption(MapTier.Favorites.name))
        val favorites = MapFilters(MapTier.Favorites, 0, MapRecency.STANDARD)
        waitFor { showsStartOf(expected(runtime, favorites)) }
        assertTrue(expected(runtime, favorites).isNotEmpty())
        assertTrue(chipSelected(Tags.MAP_CHIP_SHOW))
        assertEquals(context.getString(R.string.map_chip_show, context.getString(MapTier.Favorites.label)), chipDescription(Tags.MAP_CHIP_SHOW))
        choose(Tags.MAP_CHIP_SHOW, Tags.mapShowOption(MapTier.All.name))

        choose(Tags.MAP_CHIP_HEARD, Tags.mapHeardOption(MapRecency.Hour.name))
        val hour = MapFilters(MapTier.All, 0, MapRecency.Hour)
        waitFor { showsStartOf(expected(runtime, hour)) }
        assertTrue(chipSelected(Tags.MAP_CHIP_HEARD))
        assertEquals(context.getString(R.string.map_chip_heard, context.getString(MapRecency.Hour.label)), chipDescription(Tags.MAP_CHIP_HEARD))
        choose(Tags.MAP_CHIP_HEARD, Tags.mapHeardOption(MapRecency.Day.name))

        // The Capabilities menu stays open while toggling.
        compose.onNodeWithTag(Tags.MAP_CHIP_CAPABILITIES).performClick()
        waitForTag(Tags.mapCapabilityOption(Capabilities.REPEATER))
        compose.onNodeWithTag(Tags.mapCapabilityOption(Capabilities.REPEATER)).performClick()
        compose.waitForIdle()
        assertTrue("menu open", present(Tags.MAP_CHIP_MENU))
        val repeaters = MapFilters(MapTier.All, Capabilities.REPEATER, MapRecency.STANDARD)
        waitFor { showsStartOf(expected(runtime, repeaters)) }
        assertTrue(expected(runtime, repeaters).isNotEmpty())
        assertTrue(chipSelected(Tags.MAP_CHIP_CAPABILITIES))
        assertEquals(
            context.getString(R.string.map_chip_capabilities, context.getString(capabilityLabelRes(Capabilities.REPEATER)!!)),
            chipDescription(Tags.MAP_CHIP_CAPABILITIES),
        )
        compose.onNodeWithTag(Tags.mapCapabilityOption(Capabilities.TEXT_MESSAGES)).performClick()
        compose.waitForIdle()
        assertTrue("menu open", present(Tags.MAP_CHIP_MENU))
        val two = repeaters.copy(capabilities = Capabilities.REPEATER or Capabilities.TEXT_MESSAGES)
        waitFor { showsStartOf(expected(runtime, two)) }
        assertEquals(
            context.getString(
                R.string.map_chip_capabilities,
                context.resources.getQuantityString(R.plurals.map_capabilities_count, 2, 2),
            ),
            chipDescription(Tags.MAP_CHIP_CAPABILITIES),
        )

        // Clear filters resets every chip.
        compose.onNodeWithTag(Tags.MAP_CLEAR_FILTERS).performClick()
        waitFor { !present(Tags.MAP_CHIP_MENU) }
        waitFor { showsStartOf(expected(runtime)) }
        for (tag in listOf(Tags.MAP_CHIP_SHOW, Tags.MAP_CHIP_HEARD, Tags.MAP_CHIP_CAPABILITIES)) {
            assertTrue(tag, !chipSelected(tag))
        }
        assertEquals(MapFilters.DEFAULT.capabilities, runBlocking { fresh.host.preferences.mapFilters.first() }.capabilities)
    }

    @Test
    fun selectingARowFliesToItAboveTheSheetAndASecondTapOpensItsPage() {
        val runtime = runtime()
        show(runtime)
        openMap()
        val all = expected(runtime)
        val probe = installedProbe(all.size)
        sheetAction(R.string.map_sheet_expand)
        sheetAction(R.string.map_sheet_expand)
        waitFor { isTall() }
        waitFor { showsStartOf(all) }

        // Not the nearest: selecting it moves it to the top.
        val jules = node(runtime, "Jules Whitaker")
        assertTrue(all.indexOf(jules.key) > 0)
        scrollToRow(jules.key)
        compose.onNodeWithTag(Tags.mapRow(jules.key)).performClick()
        waitFor { rowsInOrder().firstOrNull() == jules.key }
        // A tall sheet drops to half.
        waitForShare(HALF)
        assertEquals(jules.key, onMain { probe.installed() }.selectedKey)
        assertTrue(onMain { probe.installed() }.selectedImagePresent)

        // The camera centers on it in the map above the sheet.
        val target = LatLon(jules.latitude, jules.longitude)
        val surface = compose.onNodeWithTag(Tags.MAP_SURFACE).fetchSemanticsNode().boundsInRoot
        val sheet = compose.onNodeWithTag(Tags.MAP_SHEET).fetchSemanticsNode().boundsInRoot
        waitFor {
            onMain {
                val camera = probe.camera()
                val (width, height) = probe.viewSize()
                val point = probe.screenPoint(target)
                val aimY = (camera.paddingTop + height - camera.paddingBottom) / 2
                abs(point.x - width / 2f) < 3 && abs(point.y - aimY) < 3 && surface.top + point.y < sheet.top
            }
        }

        // A second tap opens its page on the Map stack.
        compose.onNodeWithTag(Tags.mapRow(jules.key)).performClick()
        waitForTag(Tags.PEER_PAGE)
        assertEquals(Destination.Map, shell.selected)
        assertEquals(UmshKey.PeerPage(jules.peer!!.address, Destination.Map), shell.stacks.getValue(Destination.Map).last())
    }

    @Test
    fun theCameraSurvivesATabSwitch() {
        val runtime = runtime()
        show(runtime)
        openMap()
        val all = expected(runtime)
        installedProbe(all.size)
        val maya = node(runtime, "Maya Ortiz").let { LatLon(it.latitude, it.longitude) }
        // The first framing done and the camera at rest.
        compose.waitForIdle()
        Thread.sleep(SETTLE_MS)
        val before = onMain { MapDebug.probe!!.screenPoint(maya) }

        compose.onAllNodesWithTag(Tags.NAV_PEERS)[0].performClick()
        waitFor { MapDebug.liveMaps == 0 }
        compose.onAllNodesWithTag(Tags.NAV_MAP)[0].performClick()
        val probe = installedProbe(all.size)
        Thread.sleep(SETTLE_MS)
        val after = onMain { probe.screenPoint(maya) }
        assertTrue("$before → $after", abs(before.x - after.x) < 2 && abs(before.y - after.y) < 2)
    }

    @Test
    fun theMapIsOneAccessibilityNodeAndItsAttributionLinksOpen() {
        val runtime = runtime()
        show(runtime)
        openMap()
        installedProbe(expected(runtime).size)
        val surface = compose.onNodeWithTag(Tags.MAP_SURFACE, useUnmergedTree = true).fetchSemanticsNode()
        val count = context.resources.getQuantityString(R.plurals.map_nodes_count, STAGED_PINS, STAGED_PINS)
        assertEquals(listOf(context.getString(R.string.map_surface, count)), surface.config[SemanticsProperties.ContentDescription])
        // AndroidView's own interop node stays, empty; nothing in it says or does anything.
        val inside = compose.onAllNodes(hasAnyAncestor(hasTestTag(Tags.MAP_SURFACE)), useUnmergedTree = true).fetchSemanticsNodes()
            .filter { node -> node.config.iterator().hasNext() }
        assertEquals(inside.joinToString { it.config.toString() }, 0, inside.size)

        // TalkBack reads the chips, then the map, then what floats over its foot, then the list (§3.13):
        // siblings in one group, ordered by index rather than by where they sit.
        val surfaceIndex = surface.config.getOrNull(SemanticsProperties.TraversalIndex) ?: 0f
        val (chips, chipsIndex) = traversalGroup(Tags.MAP_CHIP_SHOW)
        val (overlay, overlayIndex) = traversalGroup(Tags.MAP_ATTRIBUTION)
        val (sheet, sheetIndex) = traversalGroup(Tags.MAP_SHEET_HEADER)
        val screen = chips.parent!!
        assertTrue(screen.config.getOrNull(SemanticsProperties.IsTraversalGroup) == true)
        for (node in listOf(surface, overlay, sheet)) assertEquals(screen.id, node.parent!!.id)
        assertTrue("$chipsIndex < $surfaceIndex < $overlayIndex < $sheetIndex", chipsIndex < surfaceIndex && surfaceIndex < overlayIndex && overlayIndex < sheetIndex)

        // OpenStreetMap's credit ends the line.
        compose.onNodeWithTag(Tags.MAP_ATTRIBUTION).performTouchInput { click(Offset(width - 12f, centerY)) }
        waitFor { app.launches.webPages.isNotEmpty() }
        assertEquals(listOf(OPENSTREETMAP_URL), app.launches.webPages.toList())
    }

    @Test
    fun nothingMatchingSaysSoAndClearFiltersBringsTheNodesBack() {
        val runtime = runtime()
        show(runtime)
        openMap()
        choose(Tags.MAP_CHIP_SHOW, Tags.mapShowOption(MapTier.Favorites.name))
        compose.onNodeWithTag(Tags.MAP_CHIP_CAPABILITIES).performClick()
        waitForTag(Tags.mapCapabilityOption(Capabilities.REPEATER))
        compose.onNodeWithTag(Tags.mapCapabilityOption(Capabilities.REPEATER)).performClick()
        InstrumentationRegistry.getInstrumentation().sendKeyDownUpSync(android.view.KeyEvent.KEYCODE_BACK)
        waitFor { !present(Tags.MAP_CHIP_MENU) }
        assertTrue(expected(runtime, MapFilters(MapTier.Favorites, Capabilities.REPEATER, MapRecency.STANDARD)).isEmpty())
        waitForTag(Tags.MAP_EMPTY_CLEAR)
        assertTrue(rowTextsOf(Tags.MAP_EMPTY).contains(context.getString(R.string.map_empty_no_match)))
        // An empty list lifts the sheet far enough to say why.
        waitForShare(HALF)
        // Once: lowered, it stays lowered while the answers keep coming and the list stays empty.
        sheetAction(R.string.map_sheet_collapse)
        waitFor { sheetShare() < HALF - 0.1f }
        // A narrower filter: a new answer, and the list still empty.
        choose(Tags.MAP_CHIP_HEARD, Tags.mapHeardOption(MapRecency.Hour.name))
        waitFor { chipSelected(Tags.MAP_CHIP_HEARD) }
        compose.waitForIdle()
        Thread.sleep(SETTLE_MS)
        assertTrue("still at peek: ${sheetShare()}", sheetShare() < HALF - 0.1f)
        sheetAction(R.string.map_sheet_expand)
        waitForShare(HALF)
        compose.onNodeWithTag(Tags.MAP_EMPTY_CLEAR).performClick()
        waitFor { rowsInOrder().isNotEmpty() }
    }

    @Test
    fun noLocationsOffersDiscoverAndTheList() {
        val runtime = runtime(staging = false)
        show(runtime)
        openMap()
        waitForTag(Tags.MAP_EMPTY_DISCOVER)
        assertTrue(rowTextsOf(Tags.MAP_EMPTY).contains(context.getString(R.string.map_empty_no_locations)))
        compose.onNodeWithTag(Tags.MAP_EMPTY_DISCOVER).performClick()
        waitFor { shell.stacks.getValue(Destination.Map).lastOrNull() == UmshKey.Discover(null, Destination.Map) }
        InstrumentationRegistry.getInstrumentation().sendKeyDownUpSync(android.view.KeyEvent.KEYCODE_BACK)
        waitForTag(Tags.MAP_EMPTY_SHOW_LIST)
        compose.onNodeWithTag(Tags.MAP_EMPTY_SHOW_LIST).performScrollTo().performClick()
        waitFor { shell.selected == Destination.Peers }
    }

    /** A pin's avatar is the Compose avatar, drawn by the same rules. */
    @Test
    fun aPinsAvatarMatchesTheComposeAvatar() {
        val runtime = runtime()
        val maya = node(runtime, "Maya Ortiz")
        val tallac = node(runtime, "Tallac Ridge")
        var surface = androidx.compose.ui.graphics.Color.Unspecified
        compose.setContent {
            UmshTheme(fallbackScheme = true) {
                surface = MaterialTheme.colorScheme.surface
                Box(Modifier.background(surface).padding(8.dp)) {
                    // Apart: a triangle's outline reaches past its square.
                    androidx.compose.foundation.layout.Column(verticalArrangement = androidx.compose.foundation.layout.Arrangement.spacedBy(24.dp)) {
                        PeerAvatar(maya.hint, MapNodes.shape(maya), Modifier.testTag(AVATAR_A), size = 34.dp, describe = false)
                        PeerAvatar(tallac.hint, MapNodes.shape(tallac), Modifier.testTag(AVATAR_B), size = 34.dp, describe = false)
                    }
                }
            }
        }
        compose.waitForIdle()
        val density = compose.density.density
        val bitmaps = PinBitmaps(
            context,
            Density(density, 1f),
            TextMeasurer(createFontFamilyResolver(context), Density(density, 1f), LayoutDirection.Ltr, 0),
        )
        val colors = PinColors(
            surface = surface,
            accent = androidx.compose.ui.graphics.Color.Blue,
            muted = androidx.compose.ui.graphics.Color.Gray,
            favoriteStar = FixedColors.FavoriteStar,
            caution = androidx.compose.ui.graphics.Color.Yellow,
            text = androidx.compose.ui.graphics.Color.Black,
            dark = false,
        )
        for ((tag, node) in listOf(AVATAR_A to maya, AVATAR_B to tallac)) {
            // The favorite star sits outside the avatar's square in both.
            val spec = PinSpec(node.hint, MapNodes.shape(node), favorite = false, reported = false, attributable = true, selected = false)
            val pin = bitmaps.pin(spec, colors)
            val rect = bitmaps.avatarRect(spec)
            val drawn = compose.onNodeWithTag(tag).captureToImage().asAndroidBitmap()
            val side = drawn.width
            val crop = Bitmap.createBitmap(pin, rect.left.toInt(), rect.top.toInt(), rect.width.toInt(), rect.height.toInt())
            val scaled = Bitmap.createScaledBitmap(crop, side, drawn.height, true)
            val difference = meanDifference(scaled, drawn.copy(Bitmap.Config.ARGB_8888, false))
            // Kept beside the shots, for a look when this fails.
            java.io.File(context.getExternalFilesDir(null), "shots").apply { mkdirs() }.let { dir ->
                java.io.File(dir, "avatar-$tag-pin.png").outputStream().use { scaled.compress(Bitmap.CompressFormat.PNG, 100, it) }
                java.io.File(dir, "avatar-$tag-compose.png").outputStream().use { drawn.compress(Bitmap.CompressFormat.PNG, 100, it) }
            }
            assertTrue("$tag differs by $difference", difference < AVATAR_TOLERANCE)
        }
    }

    /**
     * The mean per-channel difference of two same-sized bitmaps, 0–255,
     * inside the avatar's inscribed circle: the fill and the lettering,
     * not the backing behind its corners.
     */
    private fun meanDifference(a: Bitmap, b: Bitmap): Double {
        var total = 0L
        var counted = 0
        val radius = a.width * 0.42f
        for (y in 0 until a.height) {
            for (x in 0 until a.width) {
                val dx = x + 0.5f - a.width / 2f
                val dy = y + 0.5f - a.height / 2f
                if (dx * dx + dy * dy > radius * radius) continue
                counted++
                val p = a.getPixel(x, y)
                val q = b.getPixel(x, y)
                total += abs(AndroidColor.red(p) - AndroidColor.red(q)) +
                    abs(AndroidColor.green(p) - AndroidColor.green(q)) +
                    abs(AndroidColor.blue(p) - AndroidColor.blue(q))
            }
        }
        return total.toDouble() / (counted * 3)
    }

    private companion object {
        const val TIMEOUT = 30_000L
        const val SETTLE_MS = 1_500L
        const val STAGED_PINS = 7
        const val TALL = 0.88f
        const val HALF = 0.45f
        /** Past the sheet's 4 dp gap to the attribution, and not much. */
        val OVERLAY_GAPS = 8.dp
        const val AVATAR_A = "avatar_a"
        const val AVATAR_B = "avatar_b"
        /** Antialiasing at the edge and the lettering's hinting; a wrong fill or shape is far past it. */
        const val AVATAR_TOLERANCE = 12.0
    }
}
