package com.voria.umsh.features

import android.content.ClipboardManager
import android.os.Build
import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.width
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.longClick
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.unit.dp
import androidx.test.platform.app.InstrumentationRegistry
import com.voria.umsh.R
import com.voria.umsh.app.AppRuntime
import com.voria.umsh.app.Destination
import com.voria.umsh.app.FreshHostRule
import com.voria.umsh.app.TabletScreen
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
import com.voria.umsh.app.resultOrigin
import com.voria.umsh.core.MobileAppLifecycle
import com.voria.umsh.core.MobileIdentity
import com.voria.umsh.core.UlcpManageCategory
import com.voria.umsh.designsystem.CoordinateText
import com.voria.umsh.designsystem.LocalWindowOverride
import com.voria.umsh.designsystem.UmshTheme
import com.voria.umsh.features.map.LatLon
import com.voria.umsh.features.map.MapDebug
import com.voria.umsh.features.map.MapFilters
import com.voria.umsh.features.map.MapNaming
import com.voria.umsh.features.map.MapNodeRow
import com.voria.umsh.features.map.MapRecency
import com.voria.umsh.features.map.MapTier
import com.voria.umsh.features.map.OpenInMaps
import com.voria.umsh.features.map.PeerMapCard
import com.voria.umsh.features.remotemanagement.ManageTarget
import com.voria.umsh.models.DisplayNames
import com.voria.umsh.models.MapNode
import com.voria.umsh.services.preferences.OnboardingStep
import com.voria.umsh.services.preferences.StoredMapFilters
import java.time.Instant
import kotlin.math.abs
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.ExternalResource

/**
 * The Map tab's completion (§3.1–3.2, `map.svg` 4 and 7, `peer-page.svg`'s
 * card, `repeaters-discover.svg`'s Show on map) over the staging core, on
 * the blank style with every tile request refused.
 */
class MapCompletionTest {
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

    private fun runtime(): AppRuntime = runBlocking {
        fresh.host.preferences.setFallbackScheme(true)
        fresh.host.ensureRuntime(staging = true)
        val ready = withTimeout(TIMEOUT) { fresh.host.state.first { it is HostState.Ready } } as HostState.Ready
        val runtime = ready.runtime
        runtime.setOnboarding(OnboardingStep.Done).await()
        withTimeout(TIMEOUT) { runtime.lifecycle.first { it is MobileAppLifecycle.Running } }
        withTimeout(TIMEOUT) { runtime.radio.first { it?.position != null } }
        withTimeout(TIMEOUT) { runtime.mapNodes.first { it != null && it.size >= STAGED_PINS } }
        runtime
    }

    private fun show(runtime: AppRuntime, window: androidx.compose.material3.adaptive.WindowAdaptiveInfo = TestWindows.Phone) {
        compose.setContent {
            UmshTheme(fallbackScheme = true) {
                CompositionLocalProvider(
                    LocalAppRuntime provides runtime,
                    LocalAppCoreHost provides fresh.host,
                    LocalWindowOverride provides window,
                ) {
                    val state = rememberShellState()
                    shell = state
                    UmshShell(state)
                }
            }
        }
        compose.waitUntil(TIMEOUT) { present(Tags.NAV_MAP) }
    }

    private fun waitFor(timeout: Long = TIMEOUT, condition: () -> Boolean) = compose.waitUntil(timeout, condition)

    private fun present(tag: String) = compose.onAllNodesWithTag(tag).fetchSemanticsNodes().isNotEmpty()

    private fun waitForTag(tag: String) = waitFor { present(tag) }

    private fun <T> onMain(read: () -> T): T {
        var result: T? = null
        compose.runOnUiThread { result = read() }
        @Suppress("UNCHECKED_CAST")
        return result as T
    }

    private fun openMap() {
        compose.onAllNodesWithTag(Tags.NAV_MAP)[0].performClick()
        waitFor { present(Tags.MAP_SHEET) || present(Tags.MAP_SIDE_SHEET) }
    }

    private fun pinsDrawn() = waitFor { onMain { MapDebug.probe?.installed()?.pins } == STAGED_PINS }

    private fun node(runtime: AppRuntime, name: String): MapNode = runtime.mapNodes.value!!.first { it.peer?.advertisedName == name }

    private fun expandSheet() {
        val wanted = context.getString(R.string.map_sheet_expand)
        repeat(2) {
            val action = compose.onNodeWithTag(Tags.MAP_SHEET_HEADER).fetchSemanticsNode()
                .config[SemanticsActions.CustomActions].first { it.label == wanted }
            compose.runOnUiThread { action.action() }
            compose.waitForIdle()
        }
    }

    private fun longPressRow(key: String) {
        compose.onNodeWithTag(Tags.MAP_LIST).performScrollToNode(hasTestTag(Tags.mapRow(key)))
        compose.onNodeWithTag(Tags.mapRow(key)).performTouchInput { longClick(Offset(width * 0.3f, height / 2f)) }
        waitForTag(Tags.MAP_ROW_MENU)
    }

    private fun clipboard(): String? = onMain {
        context.getSystemService(ClipboardManager::class.java).primaryClip?.getItemAt(0)?.text?.toString()
    }

    private fun shows(text: String) = compose.onAllNodes(hasText(text, substring = true)).fetchSemanticsNodes().isNotEmpty()

    /** The camera aims at [point] in the part of the map nothing covers, within a few pixels. */
    private fun centeredOn(point: LatLon): Boolean = onMain {
        val probe = MapDebug.probe ?: return@onMain false
        val camera = probe.camera()
        val (width, height) = probe.viewSize()
        val screen = probe.screenPoint(point)
        val aimY = (camera.paddingTop + height - camera.paddingBottom) / 2
        abs(screen.x - width / 2f) < 3 && abs(screen.y - aimY) < 3
    }

    // --- Row menu (`map.svg` 4) -------------------------------------------

    /**
     * Each row kind's menu, the row alone: a node with a page has Details,
     * a node known only by its hint has none; both copy; with no Open in
     * maps app action the item is hidden. TalkBack has the same items as
     * row actions. The Map's own wiring to the resolver is
     * [openInMapsLaunchesAGeoLinkAtTheCellsDecimals]'s.
     */
    @Test
    fun theRowMenuOffersWhatEachKindOfNodeHas() {
        val runtime = runtime()
        val maya = node(runtime, "Maya Ortiz")
        val tallac = node(runtime, "Tallac Ridge")
        // A neighbor known only by its hint, as a repeater's report places one.
        val hintOnly = tallac.copy(
            key = MapNode.reportedKey(com.voria.umsh.models.Octets(byteArrayOf(0x8C.toByte(), 0x2A))),
            peer = null,
            hint = com.voria.umsh.models.NodeHint(com.voria.umsh.models.Octets(byteArrayOf(0x8C.toByte(), 0x2A)), "8C*"),
            reportedBy = tallac.peer,
            relayedName = null,
        )
        val opened = mutableListOf<String>()
        compose.setContent {
            UmshTheme(fallbackScheme = true) {
                Column {
                    for (node in listOf(maya, hintOnly)) {
                        MapNodeRow(
                            node = node,
                            title = naming.title(node),
                            subtitle = null,
                            distance = null,
                            selected = false,
                            onClick = {},
                            onDetails = node.peer?.let { peer -> { opened += peer.address } },
                            onCopyCoordinates = {},
                            onOpenInMaps = null,
                        )
                    }
                }
            }
        }
        val details = context.getString(R.string.map_details)
        val copy = context.getString(R.string.copy_coordinates)
        val openInMaps = context.getString(R.string.map_open_in_maps)
        for ((node, hasDetails) in listOf(maya to true, hintOnly to false)) {
            val actions = compose.onNodeWithTag(Tags.mapRow(node.key)).fetchSemanticsNode()
                .config.getOrNull(SemanticsActions.CustomActions).orEmpty().map { it.label }
            assertEquals(node.key, if (hasDetails) listOf(details, copy) else listOf(copy), actions)
            compose.onNodeWithTag(Tags.mapRow(node.key)).performTouchInput { longClick(Offset(width * 0.3f, height / 2f)) }
            waitForTag(Tags.MAP_ROW_MENU)
            assertEquals(node.key, hasDetails, present(Tags.MAP_ROW_DETAILS))
            assertTrue(present(Tags.MAP_ROW_COPY))
            assertFalse(present(Tags.MAP_ROW_OPEN_IN_MAPS))
            assertFalse(shows(openInMaps))
            if (hasDetails) {
                compose.onNodeWithTag(Tags.MAP_ROW_DETAILS).performClick()
                waitFor { opened == listOf(maya.peer!!.address) }
            } else {
                InstrumentationRegistry.getInstrumentation().sendKeyDownUpSync(android.view.KeyEvent.KEYCODE_BACK)
            }
            waitFor { !present(Tags.MAP_ROW_MENU) }
        }
    }

    /**
     * On the Map tab: with no map app the item is hidden; once the seam says
     * a geo: link resolves, Open in maps app is offered and launches one at
     * the cell's decimals. Copy coordinates puts the same digits on the
     * clipboard; Details opens the page on the Map stack.
     */
    @Test
    fun openInMapsLaunchesAGeoLinkAtTheCellsDecimals() {
        val runtime = runtime()
        val dev = node(runtime, "Dev Raman")
        show(runtime)
        openMap()
        pinsDrawn()
        expandSheet()

        // The real resolver: nothing opens geo: here.
        longPressRow(dev.key)
        assertFalse(present(Tags.MAP_ROW_OPEN_IN_MAPS))
        compose.onNodeWithTag(Tags.MAP_ROW_COPY).performClick()
        waitFor { !present(Tags.MAP_ROW_MENU) }
        val pair = CoordinateText.pair(dev.latitude, dev.longitude, dev.cellMeters)
        waitFor { clipboard() == pair }
        val digits = CoordinateText.digits(dev.cellMeters)
        assertEquals(digits, pair.substringBefore(",").substringAfter(".").length)
        if (Build.VERSION.SDK_INT <= Build.VERSION_CODES.S_V2) waitFor { shows(context.getString(R.string.coordinates_copied)) }

        // A map app: a new Map screen asks again.
        app.launches.geoResolves = true
        compose.onAllNodesWithTag(Tags.NAV_PEERS)[0].performClick()
        waitFor { MapDebug.liveMaps == 0 }
        openMap()
        pinsDrawn()
        expandSheet()
        longPressRow(dev.key)
        compose.onNodeWithTag(Tags.MAP_ROW_OPEN_IN_MAPS).performClick()
        waitFor { app.launches.geoLinks.isNotEmpty() }
        val expected = OpenInMaps.geoUri(dev, naming.title(dev))
        assertEquals(listOf(expected), app.launches.geoLinks.toList())
        val point = "${CoordinateText.degrees(dev.latitude, digits)},${CoordinateText.degrees(dev.longitude, digits)}"
        assertTrue(expected, expected.startsWith("geo:$point?q=$point("))

        longPressRow(dev.key)
        compose.onNodeWithTag(Tags.MAP_ROW_DETAILS).performClick()
        waitFor { shell.stacks.getValue(Destination.Map).lastOrNull() == UmshKey.PeerPage(dev.peer!!.address, Destination.Map) }
    }

    // --- Peer page card and Show on map ----------------------------------

    /**
     * Two cards rendering at once both get their picture: a newer card waits
     * for the older's snapshot rather than ending it (as when a page is
     * composed under another during a predictive back). Widths no other
     * test uses keep both out of the picture cache.
     */
    @Test
    fun twoCardsRenderingAtOnceBothGetTheirPicture() {
        val runtime = runtime()
        val placed = runtime.mapNodes.value!!.filter { it.peer != null && !it.peer!!.isCompanionRadio }.take(2)
        assertEquals(2, placed.size)
        val drawnBefore = MapDebug.cardSnapshots
        val now = Instant.now()
        compose.setContent {
            UmshTheme(fallbackScheme = true) {
                Column {
                    placed.forEachIndexed { index, node ->
                        PeerMapCard(node, null, now, null, Modifier.width((301 + 2 * index).dp))
                    }
                }
            }
        }
        waitFor { MapDebug.cardSnapshots >= drawnBefore + 2 }
    }

    /**
     * The card shows for a staged node that placed itself, drawn from the
     * blank style with no tile asked for, and not for the companion radio,
     * whose place is This radio.
     */
    @Test
    fun theCardShowsForAPlacedNodeAndNotForTheRadio() {
        val refusedBefore = app.mapNetwork.refused
        val runtime = runtime()
        show(runtime)
        val maya = node(runtime, "Maya Ortiz").peer!!
        val drawnBefore = MapDebug.cardSnapshots
        compose.runOnUiThread { shell.select(Destination.Peers); shell.openPeerFromList(maya.address) }
        waitForTag(Tags.PEER_PAGE)
        compose.onNodeWithTag(Tags.PEER_MAP_CARD).performScrollTo()
        waitFor { MapDebug.cardSnapshots > drawnBefore }
        val card = compose.onNodeWithTag(Tags.PEER_MAP_CARD).fetchSemanticsNode()
        assertEquals(listOf(context.getString(R.string.map_show_on_map)), card.config[SemanticsProperties.ContentDescription])
        val caption = card.config.getOrNull(SemanticsProperties.StateDescription)
        assertNotNull(caption)
        assertTrue(caption!!, caption.contains(context.getString(R.string.peer_map_within, "").trim()) || caption.contains("·"))
        assertNotNull(card.config.getOrNull(SemanticsActions.OnClick))
        // A static map from OpenMapTiles-schema tiles credits the schema and the data beside it.
        val credit = context.getString(R.string.peer_map_credit)
        assertTrue(credit, "OpenMapTiles" in credit && "OpenStreetMap" in credit)
        // One node: nothing inside it speaks.
        assertTrue(compose.onAllNodes(SemanticsMatcher("inside the card") { it.parent?.config?.getOrNull(SemanticsProperties.TestTag) == Tags.PEER_MAP_CARD })
            .fetchSemanticsNodes().isEmpty())

        // The staged radio advertises no place, so its page could show no card anyway; that the
        // radio never gets one is cardPin's rule (OpenInMapsTest). Here: its page has none.
        val radio = runtime.appState.value!!.peers.firstOrNull { it.isCompanionRadio }
        if (radio != null) {
            compose.runOnUiThread { shell.openPeerFromList(radio.address) }
            waitFor { shell.stacks.getValue(Destination.Peers).lastOrNull() == UmshKey.PeerPage(radio.address, Destination.Peers) }
            waitForTag(Tags.PEER_GLANCE)
            compose.waitForIdle()
            assertFalse(present(Tags.PEER_MAP_CARD))
        }
        android.util.Log.i(TAG, "companion radio row: ${radio?.address}, advertised at ${radio?.advertised?.latitude}")
        assertEquals(0, app.mapNetwork.refused - refusedBefore)
    }

    /**
     * Tapping the card selects Map, focuses the node above the sheet and
     * widens only the filters that hid it.
     */
    @Test
    fun theCardShowsTheNodeOnTheMapWideningTheFilters() {
        val runtime = runtime()
        runBlocking { fresh.host.preferences.setMapFilters(StoredMapFilters(MapTier.Favorites.stored, 0, MapRecency.Hour.stored)) }
        val tallac = node(runtime, "Tallac Ridge")
        assertFalse("Tallac Ridge is no favorite", tallac.isFavorite)
        show(runtime)
        compose.runOnUiThread { shell.select(Destination.Peers); shell.openPeerFromList(tallac.peer!!.address) }
        waitForTag(Tags.PEER_MAP_CARD)
        compose.onNodeWithTag(Tags.PEER_MAP_CARD).performScrollTo().performClick()
        waitFor { shell.selected == Destination.Map }
        waitFor { onMain { MapDebug.probe?.installed()?.selectedKey } == tallac.key }
        waitFor { centeredOn(LatLon(tallac.latitude, tallac.longitude)) }
        assertNull(shell.mapFocus)
        val stored = runBlocking { fresh.host.preferences.mapFilters.first() }
        val filters = MapFilters(MapTier.stored(stored.tier), stored.capabilities, MapRecency.stored(stored.recency))
        assertTrue("$filters admits it", filters.passes(tallac, runtime.now.value.toEpochMilli()))
        assertEquals(MapTier.Saved, filters.tier)
        // The Peers page stays where it was.
        assertEquals(UmshKey.PeerPage(tallac.peer!!.address, Destination.Peers), shell.stacks.getValue(Destination.Peers).last())
    }

    /** Show on map from a peer page on the Map stack goes back to the map, the node still selected. */
    @Test
    fun showOnMapFromAPageOnTheMapStackPopsBack() {
        val runtime = runtime()
        val jules = node(runtime, "Jules Whitaker")
        show(runtime)
        openMap()
        pinsDrawn()
        expandSheet()
        compose.onNodeWithTag(Tags.MAP_LIST).performScrollToNode(hasTestTag(Tags.mapRow(jules.key)))
        compose.onNodeWithTag(Tags.mapRow(jules.key)).performClick()
        waitFor { onMain { MapDebug.probe?.installed()?.selectedKey } == jules.key }
        compose.onNodeWithTag(Tags.mapRow(jules.key)).performClick()
        waitForTag(Tags.PEER_PAGE)
        waitFor { MapDebug.liveMaps == 0 }
        compose.onNodeWithTag(Tags.PEER_MAP_CARD).performScrollTo().performClick()
        waitFor { shell.stacks.getValue(Destination.Map).size == 1 }
        waitFor { onMain { MapDebug.probe?.installed()?.selectedKey } == jules.key }
        waitFor { centeredOn(LatLon(jules.latitude, jules.longitude)) }
        assertEquals(Destination.Map, shell.selected)
    }

    /**
     * Neighbors: a neighbor with a position offers Show on map, which
     * selects Map on the pin the map draws for it (the staged air's Glen
     * Alpine Relay placed itself, so its own).
     */
    @Test
    fun aNeighborsShowOnMapFocusesItsPin() {
        val runtime = runtime()
        show(runtime)
        compose.runOnUiThread { shell.select(Destination.Peers); shell.openPeerFromList(TALLAC) }
        waitForTag(Tags.PEER_VERB_NEIGHBORS)
        compose.onNodeWithTag(Tags.PEER_VERB_NEIGHBORS).performClick()
        waitForTag(Tags.NEIGHBORS_REFRESH)
        compose.onNodeWithTag(Tags.NEIGHBORS_REFRESH).performClick()
        waitFor(PAGE_BUDGET_MS) { textOf(Tags.NEIGHBORS_FOOTER) == context.getString(R.string.neighbors_read_now) }
        val listing = runBlocking { runtime.storedNeighbors(TALLAC) }!!
        android.util.Log.i(TAG, "listing: ${listing.entries.map { "${it.hint.hex()} ${it.peerAddress} ${it.latitude},${it.longitude}" }}")
        val placed = listing.entries.first { it.latitude != null && it.longitude != null }
        val hex = placed.hint.hex()
        compose.onNodeWithTag(Tags.NEIGHBORS_LIST).performScrollToNode(hasTestTag(Tags.neighborRow(hex)))
        val actions = compose.onNodeWithTag(Tags.neighborRow(hex)).fetchSemanticsNode()
            .config.getOrNull(SemanticsActions.CustomActions).orEmpty().map { it.label }
        assertEquals(listOf(context.getString(R.string.copy_coordinates), context.getString(R.string.map_show_on_map)), actions)
        compose.onNodeWithTag(Tags.neighborRow(hex)).performTouchInput { longClick(Offset(width * 0.3f, height / 2f)) }
        waitForTag(Tags.NEIGHBOR_SHOW_ON_MAP)
        compose.onNodeWithTag(Tags.NEIGHBOR_SHOW_ON_MAP).performClick()
        waitFor { shell.selected == Destination.Map }
        val pin = placed.peerAddress?.let { MapNode.ownKey(it) } ?: MapNode.reportedKey(placed.hint)
        val expected = com.voria.umsh.features.map.MapNodes.find(runtime.mapNodes.value!!, pin)!!
        waitFor { onMain { MapDebug.probe?.installed()?.selectedKey } == expected.key }
        waitFor { centeredOn(LatLon(expected.latitude, expected.longitude)) }
    }

    private fun textOf(tag: String): String =
        compose.onAllNodesWithTag(tag).fetchSemanticsNodes().singleOrNull()
            ?.config?.getOrNull(SemanticsProperties.Text)?.joinToString { it.text }.orEmpty()

    // --- Lifecycle ------------------------------------------------------

    /** A full-screen page over the shell takes the map down, and closing it brings exactly one back. */
    @Test
    fun aPageOverTheShellKeepsTheLiveMapCountRight() {
        val runtime = runtime()
        show(runtime)
        openMap()
        pinsDrawn()
        assertEquals(1, MapDebug.liveMaps)
        compose.runOnUiThread { shell.openRadioDetail() }
        waitFor { MapDebug.liveMaps == 0 }
        compose.runOnUiThread { shell.popAppPage() }
        pinsDrawn()
        compose.waitForIdle()
        assertEquals(1, MapDebug.liveMaps)
    }

    /**
     * The place picker over the Map tab: once its page settles, its map is
     * the only live one, and closing it leaves the Map tab's alone. Its
     * origin is the staged radio's Identity page, on the Settings stack.
     */
    @Test
    fun thePlacePickerOverTheMapKeepsTheLiveMapCountRight() {
        val runtime = runtime()
        show(runtime)
        openMap()
        pinsDrawn()
        assertEquals(1, MapDebug.liveMaps)
        val tabs = onMain { MapDebug.probe }
        assertNotNull(tabs)
        val target = ManageTarget.Radio(runtime.radio.value!!.linkId!!)
        val identity = UmshKey.ManageCategory(target, UlcpManageCategory.IDENTITY, Destination.Settings)
        compose.runOnUiThread {
            shell.stacks.getValue(Destination.Settings).addAll(listOf(UmshKey.RadioDetail, UmshKey.ManageDevice(target, Destination.Settings), identity))
            shell.openPlacePicker(identity.resultOrigin, null, null, null)
        }
        waitFor { present(Tags.PICKER) }
        // The picker's map is the newest, and the Map tab's has gone.
        waitFor { onMain { MapDebug.probe }.let { it != null && it !== tabs } && MapDebug.liveMaps == 1 }
        val picker = onMain { MapDebug.probe }
        compose.waitForIdle()
        assertTrue(present(Tags.PICKER))
        assertEquals(1, MapDebug.liveMaps)
        compose.runOnUiThread { shell.popAppPage() }
        waitFor { !present(Tags.PICKER) }
        waitFor { onMain { MapDebug.probe }.let { it != null && it !== picker } }
        pinsDrawn()
        compose.waitForIdle()
        assertEquals(1, MapDebug.liveMaps)
        assertEquals(Destination.Map, shell.selected)
    }

    // --- Tablet (`map.svg` 7) -------------------------------------------

    /**
     * At 1280 × 800 dp the list is a side sheet beside the rail, with the
     * title and count above it, and no bottom sheet; selecting a row
     * centers the node in the map's own area.
     */
    @Test
    fun onATabletTheListIsASideSheet() {
        TabletScreen.use {
            val runtime = runtime()
            val sam = node(runtime, "Sam Ihara")
            show(runtime, TestWindows.Tablet)
            openMap()
            pinsDrawn()
            assertTrue(present(Tags.MAP_SIDE_SHEET))
            assertFalse(present(Tags.MAP_SHEET))
            val side = compose.onNodeWithTag(Tags.MAP_SIDE_SHEET).fetchSemanticsNode().boundsInRoot
            val map = compose.onNodeWithTag(Tags.MAP_SURFACE).fetchSemanticsNode().boundsInRoot
            assertTrue("$side beside $map", side.right <= map.left + 1)
            assertEquals(360f, side.width / compose.density.density, 1f)
            compose.onNodeWithTag(Tags.MAP_LIST).performScrollToNode(hasTestTag(Tags.mapRow(sam.key)))
            compose.onNodeWithTag(Tags.mapRow(sam.key)).performClick()
            waitFor { onMain { MapDebug.probe?.installed()?.selectedKey } == sam.key }
            waitFor { centeredOn(LatLon(sam.latitude, sam.longitude)) }
            // The camera aims in the map's own area: no padding for the list beside it.
            assertEquals(0.0, onMain { MapDebug.probe!!.camera().paddingBottom }, 0.5)
            // A peer page from Map is full width over it, with Back.
            compose.onNodeWithTag(Tags.mapRow(sam.key)).performClick()
            waitForTag(Tags.PEER_PAGE)
            compose.onNodeWithTag(Tags.TOP_BAR_BACK).performClick()
            waitFor { shell.stacks.getValue(Destination.Map).size == 1 }
        }
    }

    private companion object {
        const val TAG = "MapCompletionTest"
        const val TIMEOUT = 30_000L
        const val PAGE_BUDGET_MS = 40_000L
        const val STAGED_PINS = 7

        fun address(seed: Int) = MobileIdentity.unlock(ByteArray(32) { seed.toByte() }).use { it.publicIdentity().canonicalAddress }

        val TALLAC = address(0x22)
    }
}
