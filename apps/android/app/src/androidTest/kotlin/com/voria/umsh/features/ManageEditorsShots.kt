package com.voria.umsh.features

import android.graphics.Bitmap
import androidx.activity.ComponentActivity
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.remember
import androidx.compose.ui.test.hasAnyAncestor
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onFirst
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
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
import com.voria.umsh.app.resultOrigin
import com.voria.umsh.app.setRemoteDeviceReachable
import com.voria.umsh.app.stagedAir
import com.voria.umsh.core.MobileDraftKind
import com.voria.umsh.core.MobileIdentity
import com.voria.umsh.core.MobileManagementDraft
import com.voria.umsh.core.UlcpManageCategory
import com.voria.umsh.designsystem.LocalWindowOverride
import com.voria.umsh.designsystem.UmshTheme
import com.voria.umsh.features.remotemanagement.ManageTarget
import com.voria.umsh.services.location.LocationGrant
import com.voria.umsh.services.location.PhoneFix
import com.voria.umsh.services.location.SharedPrecision
import java.io.File
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test

/**
 * Screenshots of `manage-device.svg` 3–6, `manage-connectivity.svg` 7 and
 * `place-picker.svg` 1–3 for the build report, and the undrawn zone list,
 * over the staged air. Off unless the run passes `-e shots <suffix>`, the
 * suffix naming the device's appearance.
 */
class ManageEditorsShots {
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
        // The accessibility tree beside it, for the TalkBack check (the AVDs carry no TalkBack).
        androidx.test.uiautomator.UiDevice.getInstance(instrumentation).dumpWindowHierarchy(File(directory, "$name-$suffix.xml"))
    }

    private fun runtime(): AppRuntime {
        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.TIRAMISU) {
            instrumentation.uiAutomation.grantRuntimePermission(context.packageName, android.Manifest.permission.POST_NOTIFICATIONS)
        }
        return runBlocking {
            fresh.host.preferences.setFallbackScheme(true)
            fresh.host.preferences.setNotificationsAsked()
            fresh.host.ensureRuntime(staging = true)
            val ready = withTimeout(TIMEOUT) { fresh.host.state.first { it is HostState.Ready } } as HostState.Ready
            withTimeout(TIMEOUT) { ready.runtime.radio.first { it?.carriesThisPhone == true && it.provisioning != null } }
            withTimeout(TIMEOUT) { ready.runtime.appState.first { state -> state?.peers?.any { it.address == TALLAC } == true } }
            ready.runtime
        }
    }

    private fun show(runtime: AppRuntime, destination: Destination? = null, keys: List<UmshKey> = emptyList()) {
        compose.setContent {
            UmshTheme(fallbackScheme = true) {
                CompositionLocalProvider(
                    LocalAppRuntime provides runtime,
                    LocalAppCoreHost provides fresh.host,
                    LocalWindowOverride provides TestWindows.Phone,
                ) {
                    val state = rememberShellState()
                    remember(state) {
                        destination?.let { state.stacks.getValue(it).addAll(keys) }
                        true
                    }
                    shell = state
                    UmshShell(state)
                }
            }
        }
        destination?.let { compose.runOnUiThread { shell.select(it) } }
    }

    private fun tallac(category: UlcpManageCategory): List<UmshKey> {
        val target = ManageTarget.Peer(TALLAC)
        return listOf(UmshKey.PeerPage(TALLAC, Destination.Peers), UmshKey.ManageDevice(target, Destination.Peers), UmshKey.ManageCategory(target, category, Destination.Peers))
    }

    /** Tallac Ridge's Identity, which a picker opens from and goes back to; its origin. */
    private fun showIdentity(runtime: AppRuntime): String {
        val keys = tallac(UlcpManageCategory.IDENTITY)
        show(runtime, Destination.Peers, keys)
        return (keys.last() as UmshKey.ManageCategory).resultOrigin
    }

    private fun present(tag: String) = compose.onAllNodesWithTag(tag, useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty()

    private fun waitFor(tag: String, timeout: Long = TIMEOUT) = compose.waitUntil(timeout) { present(tag) }

    private fun click(tag: String) {
        waitFor(tag)
        val node = compose.onNodeWithTag(tag)
        runCatching { node.performScrollTo() }
        node.performClick()
    }

    /** Refresh on a Tallac Ridge page, until it has read. */
    private fun refreshed() {
        click(Tags.MANAGE_REFRESH)
        compose.waitUntil(TIMEOUT) { present(Tags.MANAGE_REFRESH) && !present(Tags.MANAGE_CANCEL) }
    }

    /** Boards 3–5: Radio read; an edit and Back; Apply's mesh warning. */
    @Test
    fun boards3To5Radio() {
        val runtime = runtime()
        show(runtime, Destination.Peers, tallac(UlcpManageCategory.RADIO))
        waitFor(Tags.MANAGE_CATEGORY)
        refreshed()
        shot("manage-device-3")
        val probe = runBlocking { runtime.openManagement(ManageTarget.Peer(TALLAC)).await() }
        val radio = (probe.draft(MobileDraftKind.RADIO) as MobileManagementDraft.Radio).draft
        click(Tags.manageProperty(radio.spreadingFactor.propertyId))
        waitFor(Tags.MANAGE_CHOICE_MENU)
        compose.onAllNodes(hasText(context.getString(R.string.manage_radio_sf, 9)) and hasAnyAncestor(hasTestTag(Tags.MANAGE_CHOICE_MENU))).onFirst().performClick()
        waitFor(Tags.MANAGE_APPLY)
        click(Tags.TOP_BAR_BACK)
        waitFor(Tags.MANAGE_LEAVE_DIALOG)
        shot("manage-device-4")
        compose.onNodeWithTag(Tags.MANAGE_LEAVE_KEEP).performClick()
        click(Tags.MANAGE_APPLY)
        waitFor(Tags.CONFIRM_DIALOG)
        shot("manage-device-5")
        probe.release()
    }

    /** Board 6: Identity while it is being read. */
    @Test
    fun board6IdentityWaiting() {
        val runtime = runtime()
        show(runtime, Destination.Peers, tallac(UlcpManageCategory.IDENTITY))
        waitFor(Tags.MANAGE_CATEGORY)
        refreshed()
        shot("manage-identity")
        // Waiting: Tallac Ridge out of reach holds the strip up long enough to see.
        fresh.stagedAir.setRemoteDeviceReachable(false)
        click(Tags.MANAGE_REFRESH)
        waitFor(Tags.MANAGE_CANCEL)
        shot("manage-device-6")
        compose.onNodeWithTag(Tags.MANAGE_CANCEL).performClick()
        fresh.stagedAir.setRemoteDeviceReachable(true)
    }

    /** `manage-connectivity.svg` 7: Time, its clock set from this phone; and the zone list. */
    @Test
    fun board7Time() {
        val runtime = runtime()
        show(runtime, Destination.Peers, tallac(UlcpManageCategory.TIME))
        waitFor(Tags.MANAGE_CATEGORY)
        refreshed()
        click(Tags.MANAGE_TIME_SET)
        compose.waitUntil(TIMEOUT) { present(Tags.MANAGE_REFRESH) && !present(Tags.MANAGE_CANCEL) }
        shot("manage-connectivity-7")
        click(Tags.MANAGE_TIME_ZONE)
        waitFor(Tags.manageZone(0))
        shot("manage-time-zones")
        compose.onNodeWithTag(Tags.MANAGE_ZONE_SEARCH).performTextInput("Denver")
        compose.waitUntil(TIMEOUT) { !present(Tags.manageZone(2)) }
        shot("manage-time-zones-search")
    }

    /** `place-picker.svg` 1: a place, its cell drawn, from Identity's Choose on map. */
    @Test
    fun picker1ChooseAPlace() {
        location.grant.value = LocationGrant.Approximate
        location.readings.tryEmit(PhoneFix(FIX_LAT, FIX_LON, 900.0, approximate = true))
        val runtime = runtime()
        val origin = showIdentity(runtime)
        compose.runOnUiThread { shell.openPlacePicker(origin, FIX_LAT, FIX_LON, PRECISION) }
        waitFor(Tags.PICKER)
        click(Tags.PICKER_MY_LOCATION)
        Thread.sleep(MAP_SETTLE_MS)
        shot("place-picker-1")
    }

    /** `place-picker.svg` 2: My location found nothing. */
    @Test
    fun picker2PhoneNotFound() {
        location.grant.value = LocationGrant.Approximate
        val runtime = runtime()
        val origin = showIdentity(runtime)
        compose.runOnUiThread { shell.openPlacePicker(origin, null, null, PRECISION) }
        waitFor(Tags.PICKER)
        click(Tags.PICKER_MY_LOCATION)
        waitFor(Tags.PICKER_FAILED)
        Thread.sleep(MAP_SETTLE_MS)
        shot("place-picker-2")
    }

    /** `place-picker.svg` 3: a caller with no precision, so five decimals and no cell. */
    @Test
    fun picker3WithoutPrecision() {
        val runtime = runtime()
        val origin = showIdentity(runtime)
        compose.runOnUiThread { shell.openPlacePicker(origin, FIX_LAT, FIX_LON, null) }
        waitFor(Tags.PICKER)
        Thread.sleep(MAP_SETTLE_MS)
        shot("place-picker-3")
    }

    private companion object {
        const val TIMEOUT = 30_000L
        const val SETTLE_MS = 1_000L
        const val MAP_SETTLE_MS = 2_500L
        const val FIX_LAT = 38.9241
        const val FIX_LON = -120.0442

        /** About 600 m, as board 1 draws. */
        val PRECISION: Int get() = SharedPrecision.core.sizes.minBy { kotlin.math.abs(it.meters - 611.0) }.precision.toInt()

        val TALLAC = MobileIdentity.unlock(ByteArray(32) { 0x22 }).use { it.publicIdentity().canonicalAddress }
    }
}
