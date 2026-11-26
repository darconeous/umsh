package com.voria.umsh.features

import android.Manifest
import android.os.Build
import androidx.activity.ComponentActivity
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.hasAnyAncestor
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onFirst
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performImeAction
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextReplacement
import androidx.compose.ui.test.printToLog
import androidx.lifecycle.ViewModelStore
import androidx.lifecycle.ViewModelStoreOwner
import androidx.lifecycle.viewmodel.compose.LocalViewModelStoreOwner
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.Until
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
import com.voria.umsh.app.resultOrigin
import com.voria.umsh.core.MobileDraftKind
import com.voria.umsh.core.MobileIdentity
import com.voria.umsh.core.MobileManagementDraft
import com.voria.umsh.core.MobileRegionOutcomeRecord
import com.voria.umsh.core.UlcpManageCategory
import com.voria.umsh.core.draftPlace
import com.voria.umsh.core.regionCodeFromString
import com.voria.umsh.designsystem.LocalWindowOverride
import com.voria.umsh.designsystem.UmshTheme
import com.voria.umsh.features.peers.regionText
import com.voria.umsh.features.regions.RegionPlace
import com.voria.umsh.features.regions.RegionRequest
import com.voria.umsh.features.regions.RegionSuggestionScreen
import com.voria.umsh.features.regions.RegionsOutcome
import com.voria.umsh.features.remotemanagement.ManageTarget
import com.voria.umsh.features.remotemanagement.ManagedDeviceLease
import com.voria.umsh.features.remotemanagement.ValueFormats
import com.voria.umsh.services.location.LocationGrant
import com.voria.umsh.services.location.PhoneFix
import com.voria.umsh.services.mobilecore.AppLog
import java.util.Collections
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test

/**
 * Remote management IV (P4j): Repeater's flood regions as chips, its
 * tag and Apply, Update based on location into Regions for this place
 * (the advertised cell, typed Bay Area coordinates on the fixture
 * database) and back, a result whose base no longer matches dropped,
 * and This phone, asked for and too coarse, over the staged companion.
 * Tallac Ridge is across the mesh; a probe lease of the test's own sets
 * it up and reads what it holds beside the page.
 */
class ManageRepeaterTest {
    @get:Rule(order = 0) val fresh = FreshHostRule()

    @get:Rule(order = 1) val compose = createAndroidComposeRule<ComponentActivity>()

    private lateinit var shell: ShellState

    private val instrumentation get() = InstrumentationRegistry.getInstrumentation()
    private val context get() = instrumentation.targetContext
    private val location get() = (context.applicationContext as TestUmshApplication).testLocation

    @Before
    fun noNotificationAsk() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            instrumentation.uiAutomation.grantRuntimePermission(context.packageName, Manifest.permission.POST_NOTIFICATIONS)
        }
        runBlocking { fresh.host.preferences.setNotificationsAsked() }
    }

    private fun runtime(): AppRuntime = runBlocking {
        fresh.host.preferences.setFallbackScheme(true)
        fresh.host.preferences.setStagingWifiScanOnly(false)
        fresh.host.ensureRuntime(staging = true)
        val ready = withTimeout(TIMEOUT) { fresh.host.state.first { it is HostState.Ready } } as HostState.Ready
        val runtime = ready.runtime
        withTimeout(TIMEOUT) { runtime.radio.first { it?.carriesThisPhone == true && it.provisioning != null } }
        withTimeout(TIMEOUT) { runtime.appState.first { state -> state?.peers?.any { it.address == TALLAC } == true } }
        runtime
    }

    private val repeaterKey = UmshKey.ManageCategory(ManageTarget.Peer(TALLAC), UlcpManageCategory.REPEATER, Destination.Peers)

    private fun show(runtime: AppRuntime) {
        val target = ManageTarget.Peer(TALLAC)
        val keys = listOf(UmshKey.PeerPage(TALLAC, Destination.Peers), UmshKey.ManageDevice(target, Destination.Peers), repeaterKey)
        compose.setContent {
            UmshTheme(fallbackScheme = true) {
                CompositionLocalProvider(
                    LocalAppRuntime provides runtime,
                    LocalAppCoreHost provides fresh.host,
                    LocalWindowOverride provides TestWindows.Phone,
                ) {
                    val state = rememberShellState()
                    remember(state) {
                        state.stacks.getValue(Destination.Peers).addAll(keys)
                        true
                    }
                    shell = state
                    UmshShell(state)
                }
            }
        }
        compose.onNodeWithTag(Tags.CONVERSATIONS_ROOT).assertExists()
        compose.runOnUiThread { shell.select(Destination.Peers) }
        waitForTag(Tags.MANAGE_CATEGORY)
    }

    private fun waitFor(timeout: Long = TIMEOUT, condition: () -> Boolean) = try {
        compose.waitUntil(timeout, condition)
    } catch (timeout: androidx.compose.ui.test.ComposeTimeoutException) {
        runCatching { compose.onRoot(useUnmergedTree = false).printToLog(TAG) }
        throw timeout
    }

    private fun present(tag: String) = compose.onAllNodesWithTag(tag, useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty()

    private fun count(tagPrefix: String) = (0 until 32).count { present("$tagPrefix$it") }

    private fun waitForTag(tag: String, timeout: Long = TIMEOUT) = waitFor(timeout) { present(tag) }

    private fun text(id: Int, vararg args: Any) = context.getString(id, *args)

    private fun shows(text: String) = compose.onAllNodes(hasText(text, substring = true), useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty()

    private fun errorOf(tag: String): String? =
        compose.onAllNodesWithTag(tag).fetchSemanticsNodes().firstOrNull()?.config?.getOrNull(SemanticsProperties.Error)

    private fun editable(tag: String): String =
        compose.onAllNodesWithTag(tag).fetchSemanticsNodes().firstOrNull()?.config?.getOrNull(SemanticsProperties.EditableText)?.text.orEmpty()

    private fun descriptionOf(tag: String): String =
        compose.onAllNodesWithTag(tag).fetchSemanticsNodes().firstOrNull()?.config?.getOrNull(SemanticsProperties.ContentDescription)?.joinToString().orEmpty()

    private fun enabled(tag: String): Boolean =
        compose.onAllNodesWithTag(tag).fetchSemanticsNodes().firstOrNull()?.config?.getOrNull(SemanticsProperties.Disabled) == null

    private fun click(tag: String) {
        waitForTag(tag)
        val node = compose.onNodeWithTag(tag)
        runCatching { node.performScrollTo() }
        node.performClick()
    }

    private fun type(tag: String, text: String) {
        waitForTag(tag)
        val node = compose.onNodeWithTag(tag)
        runCatching { node.performScrollTo() }
        node.performTextReplacement(text)
    }

    /** Types [text] into the Add region field and presses Done. */
    private fun addRegion(text: String) {
        type(Tags.REGION_FIELD, text)
        compose.onNodeWithTag(Tags.REGION_FIELD).performImeAction()
        compose.waitForIdle()
    }

    private fun pick(rowTag: String, label: String) {
        click(rowTag)
        waitForTag(Tags.MANAGE_CHOICE_MENU)
        compose.onAllNodes(hasText(label) and hasAnyAncestor(hasTestTag(Tags.MANAGE_CHOICE_MENU))).onFirst().performClick()
        waitFor { !present(Tags.MANAGE_CHOICE_MENU) }
    }

    /** The chips' TalkBack names, in order: "Remove EUG". */
    private fun chips(): List<String> = (0 until count("region_chip/")).map { descriptionOf(Tags.regionChip(it)) }

    private fun removing(vararg regions: String) = regions.map { text(R.string.manage_region_remove, it) }

    private fun probe(runtime: AppRuntime, target: ManageTarget = ManageTarget.Peer(TALLAC)): ManagedDeviceLease =
        runBlocking { runtime.openManagement(target).await() }

    /**
     * Tallac's forwarding set by the probe and read back: [regions] and
     * the tag [tag] spells (empty never tags), and nothing else changed.
     */
    private fun setRepeater(probe: ManagedDeviceLease, regions: List<String>, tag: String, mode: Long? = null) = runBlocking {
        withTimeout(SETUP_TIMEOUT) {
            probe.loadCard().await()
            probe.refreshCategory(UlcpManageCategory.REPEATER).await()
            val draft = (probe.draft(MobileDraftKind.REPEATER) as MobileManagementDraft.Repeater).draft
            val wanted = draft.copy(
                mode = draft.mode.copy(value = mode ?: draft.mode.value),
                regions = draft.regions.copy(value = regions),
                defaultRegion = draft.defaultRegion.copy(text = tag),
            )
            val outcome = probe.apply(MobileManagementDraft.Repeater(wanted)).await()
            android.util.Log.i(TAG, "Tallac's forwarding set to $regions, tag '$tag': $outcome")
        }
    }

    private fun held(probe: ManagedDeviceLease) = probe.view.value.readings[UlcpManageCategory.REPEATER]?.properties

    /** Refresh on the page across the mesh, until Repeater has read. */
    private fun refreshed(probe: ManagedDeviceLease) {
        click(Tags.MANAGE_REFRESH)
        waitFor { probe.view.value.readings[UlcpManageCategory.REPEATER]?.isFresh == true && !probe.view.value.busy }
        waitForTag(Tags.REGION_FIELD)
    }

    /**
     * Flood regions over the mesh: added as typed and shown as a short
     * code reads; text that is not a region keeps its sentence and stays
     * in the field; one already listed clears without a word; a chip
     * removes its region; Tag untagged floods offers what is listed; Apply
     * writes the list and the tag.
     */
    @Test
    fun floodRegionsAddRemoveTagAndApply() {
        val runtime = runtime()
        val probe = probe(runtime)
        setRepeater(probe, emptyList(), "")
        show(runtime)
        refreshed(probe)
        assertTrue("empty means every flood", present(Tags.MANAGE_REPEATER_EMPTY))
        assertEquals(emptyList<String>(), chips())

        addRegion("eug")
        addRegion("Willamette Valley")
        waitFor { chips() == removing("EUG", "Willamette Valley") }
        assertEquals("", editable(Tags.REGION_FIELD))
        assertFalse(present(Tags.MANAGE_REPEATER_EMPTY))

        // Not a region: its sentence, and the text kept to fix.
        val tooLong = "Willamette Valley and the Coast Range"
        addRegion(tooLong)
        assertEquals(text(R.string.manage_repeater_region_invalid), errorOf(Tags.REGION_FIELD))
        assertEquals(tooLong, editable(Tags.REGION_FIELD))
        assertEquals(2, chips().size)

        // Listed already: cleared, nothing said, nothing added.
        addRegion("EUG")
        waitFor { editable(Tags.REGION_FIELD).isEmpty() }
        assertEquals(null, errorOf(Tags.REGION_FIELD))
        assertEquals(removing("EUG", "Willamette Valley"), chips())

        addRegion("or")
        waitFor { chips() == removing("EUG", "Willamette Valley", "OR") }
        click(Tags.regionChip(1))
        waitFor { chips() == removing("EUG", "OR") }

        pick(Tags.MANAGE_REPEATER_TAG, "OR")
        waitFor { compose.onAllNodesWithTag(Tags.MANAGE_REPEATER_TAG).fetchSemanticsNodes().firstOrNull()?.config?.getOrNull(SemanticsProperties.StateDescription) == "OR" }

        click(Tags.MANAGE_APPLY)
        waitFor { held(probe)?.repeaterRegions == listOf("EUG", "or") && !probe.view.value.busy }
        assertTrue(held(probe)?.repeaterDefaultRegion?.contentEquals(regionCodeFromString("OR")) == true)
        waitForTag(Tags.MANAGE_REFRESH)

        // Leave untagged is a choice too.
        pick(Tags.MANAGE_REPEATER_TAG, text(R.string.manage_repeater_leave_untagged))
        click(Tags.MANAGE_APPLY)
        waitFor { held(probe)?.repeaterDefaultRegion?.isEmpty() != false && !probe.view.value.busy }
        probe.release()
    }

    /**
     * Update based on location across the mesh: Identity and GNSS come
     * from what was last read, so This phone is not offered and the
     * advertised cell leads; the fixture database answers it, then typed
     * Bay Area coordinates; Add 1 missing fills the chips; Apply writes
     * them.
     */
    @Test
    fun updateBasedOnLocationFillsTheChips() {
        val runtime = runtime()
        val probe = probe(runtime)
        setRepeater(probe, listOf("SJC"), "")
        // Where Tallac says it is, as its owner set it; then what Identity
        // holds sits in the engine's cache, as a page opened earlier leaves it.
        runBlocking {
            withTimeout(SETUP_TIMEOUT) {
                probe.refreshCategory(UlcpManageCategory.IDENTITY).await()
                val identity = (probe.draft(MobileDraftKind.IDENTITY) as MobileManagementDraft.Identity).draft
                val placed = draftPlace(identity.copy(selfPositions = identity.selfPositions.copy(value = false)), TALLAC_LAT, TALLAC_LON)
                android.util.Log.i(TAG, "Tallac placed: ${probe.apply(MobileManagementDraft.Identity(placed)).await()}")
                probe.refreshCategory(UlcpManageCategory.IDENTITY).await()
            }
        }
        val cell = probe.view.value.readings[UlcpManageCategory.IDENTITY]?.properties?.identLocation
        android.util.Log.i(TAG, "Tallac advertises ${cell?.let(ValueFormats::hex)}")
        assertNotNull("Tallac advertises a cell", cell)
        show(runtime)
        refreshed(probe)
        assertEquals(removing("SJC"), chips())

        click(Tags.REGION_UPDATE)
        waitForTag(Tags.REGION_SUGGESTION)
        val suggestion = shell.appStack.last() as UmshKey.RegionSuggestion
        android.util.Log.i(TAG, "suggestion: $suggestion; Identity fresh ${probe.view.value.readings[UlcpManageCategory.IDENTITY]?.isFresh}")
        assertEquals(repeaterKey.resultOrigin, suggestion.origin)
        assertEquals(listOf("SJC"), suggestion.request.regions)
        assertFalse("across the mesh the phone stands for nothing", suggestion.request.offersPhone)
        assertEquals(ValueFormats.hex(cell!!), suggestion.request.advertisedCell)
        assertFalse(present(Tags.regionPlace(RegionPlace.Phone.name)))
        assertTrue(present(Tags.regionPlace(RegionPlace.Manual.name)))

        // The advertised cell, chosen first: the fixture's California.
        waitFor { present(Tags.REGION_DATA_VERSION) || present(Tags.REGION_PROBLEM) }
        assertFalse(present(Tags.REGION_PROBLEM))
        assertTrue(shows(text(R.string.region_layer_state)))
        assertTrue(present(Tags.REGION_SUMMARY))

        // Typed Bay Area coordinates, as an operator setting up a node elsewhere would.
        click(Tags.regionPlace(RegionPlace.Manual.name))
        type(Tags.REGION_LATITUDE, "37.5119")
        type(Tags.REGION_LONGITUDE, "−122.2495")
        waitFor { shows(text(R.string.region_layer_custom)) && present(Tags.REGION_ADD_MISSING) }
        assertTrue(shows(text(R.string.region_layer_metro)))
        assertTrue("SJC is kept by Add", shows(text(R.string.region_change_kept)))
        val proposed = runBlocking {
            fresh.host.let { (context.applicationContext as TestUmshApplication).regions }.propose(
                com.voria.umsh.core.MobileRegionPositionRecord(37.5119, -122.2495, null, null),
                listOf("SJC"),
                null,
            )
        }
        val missing = proposed.addMissing.regions.size - 1
        android.util.Log.i(TAG, "add missing: ${proposed.addMissing.regions}; replace: ${proposed.replace.regions}")
        assertTrue(shows(context.resources.getQuantityString(R.plurals.region_add_missing, missing, missing)))

        click(Tags.REGION_ADD_MISSING)
        waitFor { !present(Tags.REGION_SUGGESTION) }
        val expected = proposed.addMissing.regions
        waitFor { chips() == removing(*expected.map(::regionText).toTypedArray()) }
        waitForTag(Tags.MANAGE_APPLY)
        click(Tags.MANAGE_APPLY)
        waitFor { held(probe)?.repeaterRegions?.map { it.lowercase() } == expected.map { it.lowercase() } && !probe.view.value.busy }
        probe.release()
    }

    /**
     * A list accepted for a base the page no longer holds is dropped, as
     * after process death; one for the base it holds is taken.
     */
    @Test
    fun aResultWhoseBaseNoLongerMatchesIsDropped() {
        val runtime = runtime()
        val probe = probe(runtime)
        setRepeater(probe, listOf("SJC"), "")
        show(runtime)
        refreshed(probe)
        val request = RegionRequest(listOf("OAK"), null)
        compose.runOnUiThread { shell.openRegionSuggestion(repeaterKey, request) }
        waitForTag(Tags.REGION_SUGGESTION)
        val stale = shell.appStack.last() as UmshKey.RegionSuggestion
        compose.runOnUiThread {
            shell.deliverRegions(stale, RegionsOutcome.of(MobileRegionOutcomeRecord(listOf("OAK", "SFO"), null, true), request))
        }
        waitFor { !present(Tags.REGION_SUGGESTION) && shell.pendingResult == null }
        compose.waitForIdle()
        assertEquals(removing("SJC"), chips())
        assertFalse("nothing to apply", present(Tags.MANAGE_APPLY))

        val current = RegionRequest(listOf("SJC"), null)
        compose.runOnUiThread { shell.openRegionSuggestion(repeaterKey, current) }
        waitForTag(Tags.REGION_SUGGESTION)
        val matching = shell.appStack.last() as UmshKey.RegionSuggestion
        compose.runOnUiThread {
            shell.deliverRegions(matching, RegionsOutcome.of(MobileRegionOutcomeRecord(listOf("SJC", "SFO"), null, true), current))
        }
        waitFor { chips() == removing("SJC", "SFO") }
        waitForTag(Tags.MANAGE_APPLY)
        probe.release()
    }

    /**
     * Over the staged companion, where this phone stands for the device:
     * This phone is offered first, and with no location allowed it asks
     * (D19); refused, it says the phone could not find itself. A fix good
     * only to 30 km is too coarse to suggest from (the core's ceiling is
     * 25 km); one good to 20 km is proposed from, widened.
     */
    @Test
    fun thisPhoneAsksAndATooCoarseFixSaysSo() {
        val runtime = runtime()
        val companion = ManageTarget.Radio(runtime.radio.value!!.linkId!!)
        val lease = probe(runtime, companion)
        val request = runBlocking {
            withTimeout(SETUP_TIMEOUT) {
                lease.loadCard().await()
                lease.loadCategory(UlcpManageCategory.IDENTITY).await()
                lease.loadCategory(UlcpManageCategory.GNSS).await()
            }
            val view = lease.view.value
            val identity = view.readings[UlcpManageCategory.IDENTITY]?.properties
            val fix = view.readings[UlcpManageCategory.GNSS]?.properties?.gnss
            RegionRequest(
                regions = emptyList(),
                defaultRegion = null,
                advertisedCell = identity?.identLocation?.takeIf { it.isNotEmpty() }?.let(ValueFormats::hex),
                advertisedLatitude = identity?.identLatitudeDeg,
                advertisedLongitude = identity?.identLongitudeDeg,
                fixLatitude = fix?.latitudeDeg,
                fixLongitude = fix?.longitudeDeg,
                fixAccuracyDecimeters = fix?.accuracyDm?.toInt(),
                offersPhone = view.record.phoneStandsForDevice,
            )
        }
        android.util.Log.i(TAG, "the companion's request: $request")
        assertTrue("the staged companion is at this phone", request.offersPhone)

        val logged = Collections.synchronizedList(mutableListOf<String>())
        val previous = AppLog.sink
        AppLog.sink = AppLog.Sink { level, tag, message ->
            logged += message
            previous.write(level, tag, message)
        }
        try {
            // No location allowed: choosing This phone (it leads) asks.
            location.grant.value = LocationGrant.None
            suggest(runtime, request, settle = false)
            val device = UiDevice.getInstance(instrumentation)
            val dialog = device.wait(Until.hasObject(By.pkg(PERMISSION_CONTROLLER)), DIALOG_WAIT_MS)
            if (dialog) device.pressBack()
            waitForTag(Tags.regionPlace(RegionPlace.Phone.name))
            waitFor { logged.any { it.startsWith("location: ") } }
            android.util.Log.i(TAG, "asked: dialog shown $dialog; ${logged.filter { it.startsWith("location: ") }}")
            waitFor { shows(text(R.string.region_phone_unavailable)) }

            // A fix good only to 30 km: the database will not guess.
            location.grant.value = LocationGrant.Precise
            location.readings.tryEmit(PhoneFix(BAY_LAT, BAY_LON, 30_000.0, approximate = false))
            suggest(runtime, request)
            waitForTag(Tags.REGION_PROBLEM)
            assertTrue(shows(text(R.string.region_error_too_coarse)))
            assertFalse(present(Tags.REGION_ADD_MISSING))

            // Choosing another place clears it.
            click(Tags.regionPlace(RegionPlace.Manual.name))
            waitFor { !present(Tags.REGION_PROBLEM) }

            // Good to 20 km: proposed from, across the whole circle.
            location.readings.tryEmit(PhoneFix(BAY_LAT, BAY_LON, 20_000.0, approximate = false))
            suggest(runtime, request)
            waitFor { present(Tags.REGION_DATA_VERSION) || present(Tags.REGION_PROBLEM) }
            android.util.Log.i(TAG, "20 km: problem ${present(Tags.REGION_PROBLEM)}, uncertain ${present(Tags.REGION_UNCERTAIN)}")
            assertFalse(present(Tags.REGION_PROBLEM))
        } finally {
            AppLog.sink = previous
            lease.release()
        }
    }

    /** The suggestion [suggest] shows, and the store it is made over: a new one each time. */
    private val suggesting = mutableStateOf<Pair<RegionRequest, ViewModelStoreOwner>?>(null)
    private var suggestingShown = false

    /**
     * Regions for this place alone, over a store of its own, so each
     * opening starts afresh with no reading of this phone held.
     */
    private fun suggest(runtime: AppRuntime, request: RegionRequest, settle: Boolean = true) {
        val store = object : ViewModelStoreOwner {
            override val viewModelStore = ViewModelStore()
        }
        if (!suggestingShown) {
            suggestingShown = true
            suggesting.value = request to store
            compose.setContent {
                UmshTheme(fallbackScheme = true) {
                    val shown = suggesting.value ?: return@UmshTheme
                    key(shown.second) {
                        CompositionLocalProvider(
                            LocalAppRuntime provides runtime,
                            LocalAppCoreHost provides fresh.host,
                            LocalViewModelStoreOwner provides shown.second,
                        ) {
                            RegionSuggestionScreen(shown.first, onClose = {}, onAccepted = {}, onChooseOnMap = { _, _ -> })
                        }
                    }
                }
            }
        }
        compose.runOnUiThread { suggesting.value = request to store }
        // Asking for location puts the system's dialog over the activity,
        // which leaves no hierarchy to wait on until it is answered.
        if (settle) {
            compose.waitForIdle()
            waitForTag(Tags.REGION_SUGGESTION)
        }
    }

    private companion object {
        const val TAG = "ManageRepeaterTest"
        const val TIMEOUT = 30_000L
        const val SETUP_TIMEOUT = 60_000L
        const val DIALOG_WAIT_MS = 5_000L
        const val PERMISSION_CONTROLLER = "com.android.permissioncontroller"

        /** San Carlos, inside the fixture's Bay Area. */
        const val BAY_LAT = 37.5119
        const val BAY_LON = -122.2495

        /** Tallac Ridge, above Lake Tahoe: inside the fixture's California. */
        const val TALLAC_LAT = 38.9241
        const val TALLAC_LON = -120.0442

        val TALLAC = MobileIdentity.unlock(ByteArray(32) { 0x22 }).use { it.publicIdentity().canonicalAddress }
    }
}
