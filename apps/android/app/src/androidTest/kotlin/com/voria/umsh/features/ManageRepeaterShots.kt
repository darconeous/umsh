package com.voria.umsh.features

import android.graphics.Bitmap
import androidx.activity.ComponentActivity
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.remember
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextReplacement
import androidx.test.platform.app.InstrumentationRegistry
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
import com.voria.umsh.core.MobileDraftKind
import com.voria.umsh.core.MobileIdentity
import com.voria.umsh.core.MobileManagementDraft
import com.voria.umsh.core.UlcpManageCategory
import com.voria.umsh.designsystem.LocalWindowOverride
import com.voria.umsh.designsystem.UmshTheme
import com.voria.umsh.features.regions.RegionPlace
import com.voria.umsh.features.regions.RegionRequest
import com.voria.umsh.features.remotemanagement.ManageTarget
import com.voria.umsh.features.remotemanagement.ManagedDeviceLease
import com.voria.umsh.features.remotemanagement.ValueFormats
import com.voria.umsh.services.location.LocationGrant
import com.voria.umsh.services.location.PhoneFix
import java.io.File
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test

/**
 * Screenshots of `manage-device.svg` 7 and `region-suggestion.svg` 1–3
 * for the build report, over the staged air and the fixture region
 * database (Bay Area places, not the boards' Eugene), with each one's
 * accessibility dump beside it. Off unless the run passes `-e shots
 * <suffix>`, the suffix naming the device's appearance.
 */
class ManageRepeaterShots {
    @get:Rule(order = 0) val fresh = FreshHostRule()

    @get:Rule(order = 1) val compose = createAndroidComposeRule<ComponentActivity>()

    private lateinit var shell: ShellState

    private val suffix: String? get() = InstrumentationRegistry.getArguments().getString("shots")

    private val instrumentation get() = InstrumentationRegistry.getInstrumentation()
    private val context get() = instrumentation.targetContext
    private val location get() = (context.applicationContext as TestUmshApplication).testLocation

    @Before
    fun onlyWhenAsked() = assumeTrue(suffix != null)

    private fun shot(name: String) {
        compose.waitForIdle()
        Thread.sleep(SETTLE_MS)
        val bitmap = instrumentation.uiAutomation.takeScreenshot() ?: return
        val directory = File(context.getExternalFilesDir(null), "shots").apply { mkdirs() }
        File(directory, "$name-$suffix.png").outputStream().use { bitmap.compress(Bitmap.CompressFormat.PNG, 100, it) }
        androidx.test.uiautomator.UiDevice.getInstance(instrumentation).dumpWindowHierarchy(File(directory, "$name-$suffix.xml"))
    }

    private fun runtime(): AppRuntime {
        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.TIRAMISU) {
            instrumentation.uiAutomation.grantRuntimePermission(context.packageName, android.Manifest.permission.POST_NOTIFICATIONS)
        }
        return runBlocking {
            fresh.host.preferences.setFallbackScheme(true)
            fresh.host.preferences.setNotificationsAsked()
            fresh.host.preferences.setStagingWifiScanOnly(false)
            fresh.host.ensureRuntime(staging = true)
            val ready = withTimeout(TIMEOUT) { fresh.host.state.first { it is HostState.Ready } } as HostState.Ready
            withTimeout(TIMEOUT) { ready.runtime.radio.first { it?.carriesThisPhone == true && it.provisioning != null } }
            withTimeout(TIMEOUT) { ready.runtime.appState.first { state -> state?.peers?.any { it.address == TALLAC } == true } }
            ready.runtime
        }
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
        compose.runOnUiThread { shell.select(Destination.Peers) }
        waitFor(Tags.MANAGE_CATEGORY)
    }

    private fun present(tag: String) = compose.onAllNodesWithTag(tag, useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty()

    private fun waitFor(tag: String, timeout: Long = TIMEOUT) = compose.waitUntil(timeout) { present(tag) }

    private fun click(tag: String) {
        waitFor(tag)
        val node = compose.onNodeWithTag(tag)
        runCatching { node.performScrollTo() }
        node.performClick()
    }

    private fun probe(runtime: AppRuntime): ManagedDeviceLease = runBlocking { runtime.openManagement(ManageTarget.Peer(TALLAC)).await() }

    /** Board 7's forwarding on Tallac Ridge: adaptive, EUG, OR and SJC, tagging with EUG, and MeshCore forwarded. */
    private fun board7Settings(probe: ManagedDeviceLease) = runBlocking {
        withTimeout(SETUP_TIMEOUT) {
            probe.loadCard().await()
            probe.refreshCategory(UlcpManageCategory.REPEATER).await()
            val repeater = (probe.draft(MobileDraftKind.REPEATER) as MobileManagementDraft.Repeater).draft
            val forwarding = repeater.copy(
                mode = repeater.mode.copy(value = ADAPTIVE),
                regions = repeater.regions.copy(value = listOf("EUG", "OR", "SJC")),
                defaultRegion = repeater.defaultRegion.copy(text = "EUG"),
            )
            android.util.Log.i(TAG, "repeater: ${probe.apply(MobileManagementDraft.Repeater(forwarding)).await()}")
            (probe.draft(MobileDraftKind.MESH_CORE) as? MobileManagementDraft.MeshCore)?.draft?.let { meshCore ->
                val on = meshCore.copy(enabled = meshCore.enabled.copy(value = true), policy = meshCore.policy.copy(value = 0))
                android.util.Log.i(TAG, "MeshCore: ${probe.apply(MobileManagementDraft.MeshCore(on)).await()}")
            }
        }
    }

    /** Board 7: Repeater, with its chips, tag, thresholds and the MeshCore row. */
    @Test
    fun board7Repeater() {
        val runtime = runtime()
        val probe = probe(runtime)
        board7Settings(probe)
        show(runtime)
        click(Tags.MANAGE_REFRESH)
        compose.waitUntil(TIMEOUT) { present(Tags.MANAGE_REFRESH) && !present(Tags.MANAGE_CANCEL) && present(Tags.REGION_FIELD) }
        shot("manage-device-7")
        probe.release()
    }

    /**
     * Regions for this place over Tallac's Repeater page, opened as from a
     * link at the device (This phone offered), on the Bay Area fixture:
     * the list holds CA (which the place has) and SJC (which it does not).
     */
    private fun suggestion(runtime: AppRuntime) {
        show(runtime)
        val request = RegionRequest(
            regions = listOf("CA", "SJC"),
            defaultRegion = null,
            advertisedCell = cell(BAY_LAT + 0.004, BAY_LON - 0.006, 4),
            advertisedLatitude = BAY_LAT + 0.004,
            advertisedLongitude = BAY_LON - 0.006,
            offersPhone = true,
        )
        compose.runOnUiThread { shell.openRegionSuggestion(repeaterKey, request) }
        waitFor(Tags.REGION_SUGGESTION)
    }

    /** Board 1: from this phone, with what each choice would change. */
    @Test
    fun board1FromThisPhone() {
        val runtime = runtime()
        location.grant.value = LocationGrant.Precise
        location.readings.tryEmit(PhoneFix(BAY_LAT, BAY_LON, 40.0, approximate = false))
        suggestion(runtime)
        waitFor(Tags.REGION_ADD_MISSING)
        shot("region-suggestion-1")
    }

    /** Board 2: typed coordinates, scrolled to show the fields over the results. */
    @Test
    fun board2TypedCoordinates() {
        val runtime = runtime()
        // This phone leads; allowed, it reads rather than asks.
        location.grant.value = LocationGrant.Precise
        location.readings.tryEmit(PhoneFix(BAY_LAT, BAY_LON, 40.0, approximate = false))
        suggestion(runtime)
        click(Tags.regionPlace(RegionPlace.Manual.name))
        waitFor(Tags.REGION_LATITUDE)
        compose.onNodeWithTag(Tags.REGION_LATITUDE).performTextReplacement("37.5119")
        compose.onNodeWithTag(Tags.REGION_LONGITUDE).performTextReplacement("−122.2495")
        compose.runOnUiThread { compose.activity.window.decorView.clearFocus() }
        waitFor(Tags.REGION_ADD_MISSING)
        compose.onNodeWithTag(Tags.REGION_CHOOSE_ON_MAP).performScrollTo()
        compose.onNodeWithTag(Tags.REGION_LATITUDE).performScrollTo()
        shot("region-suggestion-2")
    }

    /** Board 3: this phone's fix too coarse to suggest from. */
    @Test
    fun board3TooCoarse() {
        val runtime = runtime()
        location.grant.value = LocationGrant.Precise
        location.readings.tryEmit(PhoneFix(BAY_LAT, BAY_LON, 30_000.0, approximate = false))
        suggestion(runtime)
        waitFor(Tags.REGION_PROBLEM)
        shot("region-suggestion-3")
    }

    /** The cell [latitude], [longitude] falls in at [precision] bytes, as lowercase hex. */
    private fun cell(latitude: Double, longitude: Double, precision: Int): String {
        val cells = Math.pow(16.0, precision.toDouble())
        val latitudeIndex = ((latitude + 90) / (180 / cells)).toLong()
        val longitudeIndex = ((longitude + 180) / (360 / cells)).toLong()
        return ValueFormats.hex(
            ByteArray(precision) { index ->
                val shift = 4 * (precision - 1 - index)
                ((((latitudeIndex shr shift) and 0xF) shl 4) or ((longitudeIndex shr shift) and 0xF)).toByte()
            },
        )
    }

    private companion object {
        const val TAG = "ManageRepeaterShots"
        const val TIMEOUT = 30_000L
        const val SETUP_TIMEOUT = 60_000L
        const val SETTLE_MS = 1_000L
        const val ADAPTIVE = 2L

        /** San Carlos, inside the fixture's Bay Area. */
        const val BAY_LAT = 37.5119
        const val BAY_LON = -122.2495

        val TALLAC = MobileIdentity.unlock(ByteArray(32) { 0x22 }).use { it.publicIdentity().canonicalAddress }
    }
}
