package com.voria.umsh.features

import android.Manifest
import android.os.Build
import android.text.InputType
import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.Column
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.remember
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.hasAnyAncestor
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.StateRestorationTester
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onFirst
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.printToLog
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.performTextReplacement
import androidx.lifecycle.ViewModelStore
import androidx.lifecycle.ViewModelStoreOwner
import androidx.lifecycle.viewmodel.compose.LocalViewModelStoreOwner
import androidx.test.platform.app.InstrumentationRegistry
import com.voria.umsh.R
import com.voria.umsh.app.AppRuntime
import com.voria.umsh.app.Destination
import com.voria.umsh.app.FreshHostRule
import com.voria.umsh.app.HostState
import com.voria.umsh.app.LocalAppCoreHost
import com.voria.umsh.app.LocalAppRuntime
import com.voria.umsh.app.PendingResult
import com.voria.umsh.app.ShellState
import com.voria.umsh.app.Tags
import com.voria.umsh.app.TestUmshApplication
import com.voria.umsh.app.TestWindows
import com.voria.umsh.app.UmshKey
import com.voria.umsh.app.UmshShell
import com.voria.umsh.app.rememberShellState
import com.voria.umsh.app.resultOrigin
import com.voria.umsh.core.MobileApplyResult
import com.voria.umsh.core.MobileDraftKind
import com.voria.umsh.core.MobileIdentity
import com.voria.umsh.core.MobileManagementDraft
import com.voria.umsh.core.UlcpManageCategory
import com.voria.umsh.core.draftPlace
import com.voria.umsh.core.draftSetPrecision
import com.voria.umsh.core.zoneRule
import com.voria.umsh.designsystem.FieldUnit
import com.voria.umsh.designsystem.Lengths
import com.voria.umsh.designsystem.ListJoin
import com.voria.umsh.designsystem.LocalWindowOverride
import com.voria.umsh.designsystem.SignalPresentation
import com.voria.umsh.designsystem.UmshTheme
import com.voria.umsh.features.map.MapDebug
import com.voria.umsh.features.remotemanagement.CategoryPage
import com.voria.umsh.features.remotemanagement.CityNames
import com.voria.umsh.features.remotemanagement.TimeZoneList
import com.voria.umsh.features.remotemanagement.EditorText
import com.voria.umsh.features.remotemanagement.ManageTarget
import com.voria.umsh.features.remotemanagement.ManagedDeviceLease
import com.voria.umsh.features.remotemanagement.RadioContent
import com.voria.umsh.features.remotemanagement.ValueFormats
import com.voria.umsh.features.remotemanagement.fields.NumberEntry
import com.voria.umsh.features.remotemanagement.fields.SignedNumberInputs
import com.voria.umsh.services.format.PhoneZone
import com.voria.umsh.services.location.LocationGrant
import com.voria.umsh.services.location.PhoneFix
import com.voria.umsh.services.location.SharedPrecision
import java.time.Instant
import java.util.Locale
import kotlin.math.abs
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test

/**
 * Remote management II (P4h): Radio, Identity with the place picker, and
 * Time with the zone list, over the staged air. Tallac Ridge is across the
 * mesh (its pages read on Refresh, and a radio change asks first); the
 * staged radio is over its own link (read on opening, and its phone is
 * where it is). A probe lease of the test's own reads and writes beside
 * the page's.
 */
class ManageEditorsTest {
    @get:Rule(order = 0) val fresh = FreshHostRule()

    @get:Rule(order = 1) val compose = createAndroidComposeRule<ComponentActivity>()

    private lateinit var shell: ShellState

    private val instrumentation get() = InstrumentationRegistry.getInstrumentation()
    private val context get() = instrumentation.targetContext
    private val location get() = (context.applicationContext as TestUmshApplication).testLocation
    private val locale: Locale get() = context.resources.configuration.locales[0]

    @Before
    fun noNotificationAsk() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            instrumentation.uiAutomation.grantRuntimePermission(context.packageName, Manifest.permission.POST_NOTIFICATIONS)
        }
        runBlocking { fresh.host.preferences.setNotificationsAsked() }
    }

    private fun runtime(): AppRuntime = runBlocking {
        fresh.host.preferences.setFallbackScheme(true)
        fresh.host.ensureRuntime(staging = true)
        val ready = withTimeout(TIMEOUT) { fresh.host.state.first { it is HostState.Ready } } as HostState.Ready
        val runtime = ready.runtime
        withTimeout(TIMEOUT) { runtime.radio.first { it?.carriesThisPhone == true && it.provisioning != null } }
        withTimeout(TIMEOUT) { runtime.appState.first { state -> state?.peers?.any { it.address == TALLAC } == true } }
        runtime
    }

    /**
     * The shell, with [keys] pushed on [destination]'s stack before it first
     * composes; [store] gives its ViewModels, swapped to stand for a process
     * that died.
     */
    private fun show(
        runtime: AppRuntime,
        destination: Destination? = null,
        keys: List<UmshKey> = emptyList(),
        restoration: StateRestorationTester? = null,
        store: () -> ViewModelStoreOwner? = { null },
    ) {
        val content: @androidx.compose.runtime.Composable () -> Unit = {
            UmshTheme(fallbackScheme = true) {
                val owner = store() ?: checkNotNull(LocalViewModelStoreOwner.current)
                CompositionLocalProvider(
                    LocalAppRuntime provides runtime,
                    LocalAppCoreHost provides fresh.host,
                    LocalWindowOverride provides TestWindows.Phone,
                    LocalViewModelStoreOwner provides owner,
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
        if (restoration != null) restoration.setContent(content) else compose.setContent(content)
        compose.onNodeWithTag(Tags.CONVERSATIONS_ROOT).assertExists()
        destination?.let { compose.runOnUiThread { shell.select(it) } }
    }

    private fun tallac(category: UlcpManageCategory): List<UmshKey> {
        val target = ManageTarget.Peer(TALLAC)
        return listOf(
            UmshKey.PeerPage(TALLAC, Destination.Peers),
            UmshKey.ManageDevice(target, Destination.Peers),
            UmshKey.ManageCategory(target, category, Destination.Peers),
        )
    }

    private fun companion(runtime: AppRuntime, category: UlcpManageCategory): List<UmshKey> {
        val target = ManageTarget.Radio(runtime.radio.value!!.linkId!!)
        return listOf(
            UmshKey.RadioDetail,
            UmshKey.ManageDevice(target, Destination.Settings),
            UmshKey.ManageCategory(target, category, Destination.Settings),
        )
    }

    /** Where a picker over the staged radio's Identity goes back to: the page beneath it. */
    private fun identityOrigin(runtime: AppRuntime) = (companion(runtime, UlcpManageCategory.IDENTITY).last() as UmshKey.ManageCategory).resultOrigin

    private fun companionTarget(runtime: AppRuntime) = ManageTarget.Radio(runtime.radio.value!!.linkId!!)

    private fun waitFor(timeout: Long = TIMEOUT, condition: () -> Boolean) = try {
        compose.waitUntil(timeout, condition)
    } catch (timeout: androidx.compose.ui.test.ComposeTimeoutException) {
        // What was on screen, for the report.
        runCatching { compose.onAllNodes(androidx.compose.ui.test.isRoot()).fetchSemanticsNodes().forEach { android.util.Log.i(TAG, "screen: ${it.config}") } }
        runCatching { compose.onRoot(useUnmergedTree = false).printToLog(TAG) }
        instrumentation.uiAutomation.takeScreenshot()?.let { bitmap ->
            val directory = java.io.File(context.getExternalFilesDir(null), "failures").apply { mkdirs() }
            java.io.File(directory, "${System.currentTimeMillis()}.png").outputStream().use { bitmap.compress(android.graphics.Bitmap.CompressFormat.PNG, 100, it) }
        }
        throw timeout
    }

    private fun present(tag: String) = compose.onAllNodesWithTag(tag, useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty()

    private fun waitForTag(tag: String, timeout: Long = TIMEOUT) = waitFor(timeout) { present(tag) }

    private fun text(id: Int, vararg args: Any) = context.getString(id, *args)

    private fun shows(text: String) = compose.onAllNodes(hasText(text, substring = true)).fetchSemanticsNodes().isNotEmpty()

    private fun editable(tag: String): String =
        compose.onAllNodesWithTag(tag).fetchSemanticsNodes().firstOrNull()?.config?.getOrNull(SemanticsProperties.EditableText)?.text.orEmpty()

    private fun errorOf(tag: String): String? =
        compose.onAllNodesWithTag(tag).fetchSemanticsNodes().firstOrNull()?.config?.getOrNull(SemanticsProperties.Error)

    private fun textOf(tag: String): String =
        compose.onAllNodesWithTag(tag, useUnmergedTree = true).fetchSemanticsNodes().firstOrNull()
            ?.config?.getOrNull(SemanticsProperties.Text)?.joinToString { it.text }.orEmpty()

    private fun stateOf(tag: String): String? =
        compose.onAllNodesWithTag(tag).fetchSemanticsNodes().firstOrNull()?.config?.getOrNull(SemanticsProperties.StateDescription)

    /** Clicks [tag], scrolled to first when it is in a scrolling column. */
    private fun click(tag: String) {
        waitForTag(tag)
        val node = compose.onNodeWithTag(tag)
        runCatching { node.performScrollTo() }
        node.performClick()
    }

    /** Picks the item reading [label] from the menu a row opened. */
    private fun pick(rowTag: String, label: String) {
        click(rowTag)
        waitForTag(Tags.MANAGE_CHOICE_MENU)
        compose.onAllNodes(hasText(label) and hasAnyAncestor(hasTestTag(Tags.MANAGE_CHOICE_MENU))).onFirst().performClick()
        waitFor { !present(Tags.MANAGE_CHOICE_MENU) }
    }

    private fun probe(runtime: AppRuntime, target: ManageTarget): ManagedDeviceLease = runBlocking { runtime.openManagement(target).await() }

    private fun radioDraft(probe: ManagedDeviceLease) = (probe.draft(MobileDraftKind.RADIO) as? MobileManagementDraft.Radio)?.draft

    private fun identityDraft(probe: ManagedDeviceLease) = (probe.draft(MobileDraftKind.IDENTITY) as? MobileManagementDraft.Identity)?.draft

    private fun timeDraft(probe: ManagedDeviceLease) = (probe.draft(MobileDraftKind.TIME) as? MobileManagementDraft.Time)?.draft

    /** The card, then [category] asked of the device now. */
    private fun read(probe: ManagedDeviceLease, category: UlcpManageCategory) = runBlocking {
        withTimeout(TIMEOUT) {
            probe.loadCard().await()
            probe.refreshCategory(category).await()
        }
    }

    /** Reads Identity with [read], and turns off the device placing itself, which leaves no position to set. */
    private fun handPlaced(probe: ManagedDeviceLease, read: suspend () -> Unit) = runBlocking {
        withTimeout(TIMEOUT) { read() }
        val read = checkNotNull(identityDraft(probe)) { "Identity read" }
        read.takeIf { it.selfPositions.value }?.let { positioning ->
            val off = positioning.copy(selfPositions = positioning.selfPositions.copy(value = false))
            val outcome = withTimeout(TIMEOUT) { probe.apply(MobileManagementDraft.Identity(off)).await() }
            android.util.Log.i(TAG, "self-positioning turned off: ${outcome.result}")
        }
    }

    /** Refresh on a page across the mesh, until it has read. */
    private fun refreshed(probe: ManagedDeviceLease, category: UlcpManageCategory) {
        click(Tags.MANAGE_REFRESH)
        waitFor { probe.view.value.readings[category]?.isFresh == true && !probe.view.value.busy }
    }

    // --- Radio ------------------------------------------------------------

    /** Duty-cycled receive strands nobody, so Apply writes it without asking. */
    @Test
    fun dutyCycledReceiveAppliesWithoutAsking() {
        val runtime = runtime()
        val probe = probe(runtime, ManageTarget.Peer(TALLAC))
        show(runtime, Destination.Peers, tallac(UlcpManageCategory.RADIO))
        waitForTag(Tags.MANAGE_CATEGORY)
        refreshed(probe, UlcpManageCategory.RADIO)
        val before = radioDraft(probe)!!.dutyCycledRx
        assertTrue(before.known)
        click(Tags.manageProperty(before.propertyId))
        click(Tags.MANAGE_APPLY)
        waitFor { radioDraft(probe)?.dutyCycledRx?.reported == !before.reported && !probe.view.value.busy }
        assertFalse(present(Tags.CONFIRM_DIALOG))
        probe.release()
    }

    /** Neither does a change of receive gain, picked from the settings the device lists. */
    @Test
    fun receiveGainAppliesWithoutAsking() {
        val runtime = runtime()
        val probe = probe(runtime, ManageTarget.Peer(TALLAC))
        show(runtime, Destination.Peers, tallac(UlcpManageCategory.RADIO))
        waitForTag(Tags.MANAGE_CATEGORY)
        refreshed(probe, UlcpManageCategory.RADIO)
        val before = radioDraft(probe)!!
        assertTrue(before.rxGain.known)
        val wanted = before.rxGains.first { it.toLong() != before.rxGain.reported }.toInt()
        pick(Tags.manageProperty(before.rxGain.propertyId), SignalPresentation.dbText(context.resources, wanted, locale))
        click(Tags.MANAGE_APPLY)
        waitFor { radioDraft(probe)?.rxGain?.reported == wanted.toLong() && !probe.view.value.busy }
        assertFalse(present(Tags.CONFIRM_DIALOG))
        probe.release()
    }

    /**
     * Boards 3–5 on Tallac Ridge: an edit turns Refresh into Apply; Back
     * asks with all three answers, Keep editing stays; Apply asks about
     * stranding the radio first, then writes. Apply and go back asks the
     * same, writes, and leaves.
     */
    @Test
    fun aRadioEditAppliesAfterTheStrandWarning() {
        val runtime = runtime()
        val probe = probe(runtime, ManageTarget.Peer(TALLAC))
        show(runtime, Destination.Peers, tallac(UlcpManageCategory.RADIO))
        waitForTag(Tags.MANAGE_CATEGORY)
        refreshed(probe, UlcpManageCategory.RADIO)
        val before = radioDraft(probe)!!
        assertFalse(present(Tags.MANAGE_APPLY))
        val sfTag = Tags.manageProperty(before.spreadingFactor.propertyId)
        val wanted = if (before.spreadingFactor.reported == 9L) 10 else 9
        pick(sfTag, text(R.string.manage_radio_sf, wanted))
        waitForTag(Tags.MANAGE_APPLY)

        // Back asks; Keep editing stays with the edit.
        click(Tags.TOP_BAR_BACK)
        waitForTag(Tags.MANAGE_LEAVE_DIALOG)
        assertTrue(present(Tags.MANAGE_LEAVE_APPLY) && present(Tags.MANAGE_LEAVE_DISCARD) && present(Tags.MANAGE_LEAVE_KEEP))
        compose.onNodeWithTag(Tags.MANAGE_LEAVE_KEEP).performClick()
        waitFor { !present(Tags.MANAGE_LEAVE_DIALOG) }
        assertTrue(present(Tags.MANAGE_APPLY))

        // Apply asks about stranding the radio; Cancel writes nothing.
        click(Tags.MANAGE_APPLY)
        waitForTag(Tags.CONFIRM_DIALOG)
        assertTrue(shows(text(R.string.manage_radio_warning_title)))
        assertTrue(shows(text(R.string.manage_radio_warning_body)))
        compose.onNodeWithTag(Tags.CONFIRM_ACTION).performClick()
        waitFor { radioDraft(probe)?.spreadingFactor?.reported == wanted.toLong() && !probe.view.value.busy }
        waitFor { !present(Tags.MANAGE_APPLY) }

        // Apply and go back: the same question, then the write, then the page leaves.
        val back = if (wanted == 9) 10 else 9
        pick(sfTag, text(R.string.manage_radio_sf, back))
        click(Tags.TOP_BAR_BACK)
        waitForTag(Tags.MANAGE_LEAVE_DIALOG)
        compose.onNodeWithTag(Tags.MANAGE_LEAVE_APPLY).performClick()
        waitForTag(Tags.CONFIRM_DIALOG)
        compose.onNodeWithTag(Tags.CONFIRM_ACTION).performClick()
        waitFor { radioDraft(probe)?.spreadingFactor?.reported == back.toLong() }
        waitFor { shell.stacks.getValue(Destination.Peers).last() == UmshKey.ManageDevice(ManageTarget.Peer(TALLAC), Destination.Peers) }
        probe.release()
    }

    /** Discard leaves at once and writes nothing. */
    @Test
    fun discardLeavesWithoutWriting() {
        val runtime = runtime()
        val probe = probe(runtime, companionTarget(runtime))
        show(runtime, Destination.Settings, companion(runtime, UlcpManageCategory.RADIO))
        waitFor { probe.view.value.readings[UlcpManageCategory.RADIO]?.isFresh == true && !probe.view.value.busy }
        val before = radioDraft(probe)!!
        val tag = Tags.manageProperty(before.transmitPowerDbm.propertyId)
        waitForTag(tag)
        compose.onNodeWithTag(tag).performScrollTo().performTextReplacement(NumberEntry(locale).text(before.transmitPowerDbm.reported - 2))
        waitForTag(Tags.MANAGE_APPLY)
        click(Tags.TOP_BAR_BACK)
        waitForTag(Tags.MANAGE_LEAVE_DIALOG)
        compose.onNodeWithTag(Tags.MANAGE_LEAVE_DISCARD).performClick()
        waitFor { shell.stacks.getValue(Destination.Settings).last() is UmshKey.ManageDevice }
        Thread.sleep(QUIET_MS)
        assertEquals(before.transmitPowerDbm.reported, radioDraft(probe)!!.transmitPowerDbm.reported)
        probe.release()
    }

    /**
     * A frequency below what Tallac Ridge accepts: the field turns to an
     * error saying why, whether the draft or the device refused it.
     */
    @Test
    fun aRefusedValueShowsAnErrorField() {
        val runtime = runtime()
        val probe = probe(runtime, ManageTarget.Peer(TALLAC))
        show(runtime, Destination.Peers, tallac(UlcpManageCategory.RADIO))
        waitForTag(Tags.MANAGE_CATEGORY)
        refreshed(probe, UlcpManageCategory.RADIO)
        val before = radioDraft(probe)!!
        val tag = Tags.manageProperty(before.frequencyKhz.propertyId)
        compose.onNodeWithTag(tag).performScrollTo().performTextReplacement(NumberEntry(locale).text(REFUSED_KHZ))
        compose.waitForIdle()
        if (errorOf(tag) == null) {
            click(Tags.MANAGE_APPLY)
            if (runCatching { waitForTag(Tags.CONFIRM_DIALOG, CONFIRM_WAIT_MS) }.isSuccess) {
                compose.onNodeWithTag(Tags.CONFIRM_ACTION).performClick()
            }
        }
        waitFor { errorOf(tag) != null }
        android.util.Log.i(TAG, "refused: ${errorOf(tag)}")
        assertEquals(before.frequencyKhz.reported, radioDraft(probe)!!.frequencyKhz.reported)
        probe.release()
    }

    /**
     * A transmit limit the device holds that the picker does not offer
     * (P4-D5): shown as the row's value, first in the menu and checked,
     * and still the value after a read.
     */
    @Test
    fun anOffListLimitShowsAndStaysSelected() {
        val runtime = runtime()
        val target = companionTarget(runtime)
        val probe = probe(runtime, target)
        read(probe, UlcpManageCategory.RADIO)
        val draft = radioDraft(probe)!!
        val written = runBlocking {
            withTimeout(TIMEOUT) { probe.apply(MobileManagementDraft.Radio(draft.copy(dutyLimit = draft.dutyLimit.copy(value = OFF_LIST_LIMIT)))).await() }
        }
        assertEquals(MobileApplyResult.Applied, written.result)
        show(runtime, Destination.Settings, companion(runtime, UlcpManageCategory.RADIO))
        val tag = Tags.manageProperty(draft.dutyLimit.propertyId)
        val label = ValueFormats.dutyCycle(OFF_LIST_LIMIT.toInt(), locale)
        try {
            waitFor { stateOf(tag) == label || shows(label) }
        } finally {
            android.util.Log.i(TAG, "limit row: ${stateOf(tag)}, wanted $label; device ${radioDraft(probe)?.dutyLimit}; busy ${probe.view.value.busy}")
        }
        click(tag)
        waitForTag(Tags.MANAGE_CHOICE_MENU)
        val first = compose.onAllNodesWithTag(Tags.manageChoice(0)).fetchSemanticsNodes().first()
        assertEquals(true, first.config.getOrNull(SemanticsProperties.Selected))
        assertTrue(compose.onAllNodes(hasText(label) and hasAnyAncestor(hasTestTag(Tags.manageChoice(0))), useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty())
        androidx.test.uiautomator.UiDevice.getInstance(instrumentation).pressBack()
        waitFor { !present(Tags.MANAGE_CHOICE_MENU) }
        click(Tags.MANAGE_REFRESH)
        waitFor { !probe.view.value.busy }
        assertEquals(OFF_LIST_LIMIT, radioDraft(probe)!!.dutyLimit.reported)
        assertTrue(shows(label))
        probe.release()
    }

    /**
     * An off-list bandwidth (P4-D5). The staged devices refuse a bandwidth
     * off their list, so the Radio content is composed over a reading's
     * draft holding one.
     */
    @Test
    fun anOffListBandwidthShowsAndStaysSelected() {
        val runtime = runtime()
        val probe = probe(runtime, companionTarget(runtime))
        read(probe, UlcpManageCategory.RADIO)
        val real = radioDraft(probe)!!
        val draft = MobileManagementDraft.Radio(real.copy(bandwidth = real.bandwidth.copy(reported = OFF_LIST_BANDWIDTH, value = OFF_LIST_BANDWIDTH)))
        val view = probe.view.value
        compose.setContent {
            UmshTheme(fallbackScheme = true) {
                CompositionLocalProvider(LocalAppRuntime provides runtime, LocalAppCoreHost provides fresh.host) {
                    Column {
                        RadioContent(CategoryPage(view, view.readings[UlcpManageCategory.RADIO], Instant.now(), draft, probe.review(draft)), onEdit = {})
                    }
                }
            }
        }
        val tag = Tags.manageProperty(real.bandwidth.propertyId)
        val label = ValueFormats.bandwidth(OFF_LIST_BANDWIDTH, locale)
        waitFor { shows(label) }
        click(tag)
        waitForTag(Tags.MANAGE_CHOICE_MENU)
        val first = compose.onAllNodesWithTag(Tags.manageChoice(0)).fetchSemanticsNodes().first()
        assertEquals(true, first.config.getOrNull(SemanticsProperties.Selected))
        assertTrue(compose.onAllNodes(hasText(label) and hasAnyAncestor(hasTestTag(Tags.manageChoice(0))), useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty())
        probe.release()
    }

    // --- Identity and the place picker -------------------------------------

    /**
     * Choose on map on Tallac Ridge, on the blank style: the picker opens
     * on the world without asking (P4-D18), My location with approximate
     * location flies to the fix, and Use this place hands the crosshair
     * back for the core to round to the page's precision. Use this phone's
     * position is not offered across the mesh.
     */
    @Test
    fun chooseOnMapReturnsAPlaceTheCoreRounds() {
        val runtime = runtime()
        val probe = probe(runtime, ManageTarget.Peer(TALLAC))
        show(runtime, Destination.Peers, tallac(UlcpManageCategory.IDENTITY))
        waitForTag(Tags.MANAGE_CATEGORY)
        refreshed(probe, UlcpManageCategory.IDENTITY)
        // A device placing itself has no position to set: turning that off is an edit like any other.
        identityDraft(probe)?.selfPositions?.takeIf { it.value }?.let { click(Tags.manageProperty(it.propertyId)) }
        android.util.Log.i(TAG, "Tallac's position: ${identityDraft(probe)?.position}; placing itself ${identityDraft(probe)?.selfPositions}")
        assertFalse("not across the mesh", present(Tags.MANAGE_USE_PHONE))
        val identity = identityDraft(probe)!!
        assertNotNull(identity)

        click(Tags.MANAGE_CHOOSE_ON_MAP)
        waitForTag(Tags.PICKER)
        val picker = shell.appStack.last() as UmshKey.PlacePicker
        android.util.Log.i(TAG, "picker opened for $picker")
        compose.waitForIdle()
        assertFalse("never a failure before a read", present(Tags.PICKER_FAILED))

        location.grant.value = LocationGrant.Approximate
        location.readings.tryEmit(PhoneFix(FIX_LAT, FIX_LON, 900.0, approximate = true))
        click(Tags.PICKER_MY_LOCATION)
        waitFor(MAP_TIMEOUT) {
            compose.runOnIdle { MapDebug.probe?.camera()?.target }?.let { abs(it.latitude - FIX_LAT) < 0.001 && abs(it.longitude - FIX_LON) < 0.001 } == true
        }
        compose.waitForIdle()
        Thread.sleep(SETTLE_MS)

        // A Cell other than the page's: the place goes back on that grid.
        val cell = SharedPrecision.core.sizes.map { it.precision.toInt() }.first { it != picker.precision }
        click(Tags.PICKER_CELL)
        click(Tags.pickerCell(cell))
        compose.waitForIdle()
        // What Use this place hands back, caught before the page takes it.
        compose.mainClock.autoAdvance = false
        val delivered = try {
            compose.onNodeWithTag(Tags.PICKER_USE).performClick()
            compose.runOnUiThread { shell.pendingResult } as PendingResult.Place
        } finally {
            compose.mainClock.autoAdvance = true
        }
        assertEquals(cell, delivered.precision)
        waitFor { !present(Tags.PICKER) }
        val expected = draftPlace(draftSetPrecision(identity, cell.toUByte()), delivered.latitude, delivered.longitude).position
        waitFor { present(Tags.MANAGE_APPLY) }
        waitFor { shows(EditorText.precision(context.resources, cell, locale)) }
        // The page holds the core's place for what the picker handed back, exactly as it shows it.
        val decimals = editable(Tags.MANAGE_LATITUDE).substringAfter(java.text.DecimalFormatSymbols.getInstance(locale).decimalSeparator, "").length
        android.util.Log.i(TAG, "delivered $delivered, core ${expected.latitude}, ${expected.longitude}, shown ${editable(Tags.MANAGE_LATITUDE)}, ${editable(Tags.MANAGE_LONGITUDE)}")
        assertEquals(NumberEntry(locale).text(expected.latitude!!, decimals), editable(Tags.MANAGE_LATITUDE))
        assertEquals(NumberEntry(locale).text(expected.longitude!!, decimals), editable(Tags.MANAGE_LONGITUDE))
        probe.release()
    }

    /** With no grant the picker opens on the world and reads nothing; with approximate and no fix, the failure line shows only after a read. */
    @Test
    fun thePickerNeverAsksOnOpening() {
        val runtime = runtime()
        val origin = identityOrigin(runtime)
        show(runtime, Destination.Settings, companion(runtime, UlcpManageCategory.IDENTITY))
        compose.runOnUiThread { shell.openPlacePicker(origin, null, null, PRECISION) }
        waitForTag(Tags.PICKER)
        waitFor(MAP_TIMEOUT) { compose.runOnIdle { MapDebug.probe?.camera() } != null }
        Thread.sleep(SETTLE_MS)
        val camera = compose.runOnIdle { MapDebug.probe!!.camera() }
        assertEquals(20.0, camera.target.latitude, 0.5)
        assertEquals(0.0, camera.target.longitude, 0.5)
        assertFalse(present(Tags.PICKER_FAILED))

        location.grant.value = LocationGrant.Approximate
        click(Tags.PICKER_MY_LOCATION)
        waitForTag(Tags.PICKER_FAILED)
    }

    /** After process death the picker comes back where it was, at the Cell chosen. */
    @Test
    fun thePickersCameraAndCellSurviveARestore() {
        val runtime = runtime()
        val restoration = StateRestorationTester(compose)
        var store: ViewModelStoreOwner? = null
        val origin = identityOrigin(runtime)
        show(runtime, Destination.Settings, companion(runtime, UlcpManageCategory.IDENTITY), restoration = restoration, store = { store })
        compose.runOnUiThread { shell.openPlacePicker(origin, FIX_LAT, FIX_LON, PRECISION) }
        waitForTag(Tags.PICKER)
        click(Tags.PICKER_CELL)
        // Two sizes coarser: still a span the camera can center at any latitude.
        val coarser = SharedPrecision.core.sizes.let { it[it.size / 2 - 2].precision.toInt() }
        assertNotEquals(PRECISION, coarser)
        click(Tags.pickerCell(coarser))
        waitFor { !present(Tags.pickerCell(coarser)) }
        waitFor { stateOf(Tags.PICKER_CELL) == EditorText.cellSize(coarser, locale) }
        location.grant.value = LocationGrant.Precise
        location.readings.tryEmit(PhoneFix(MOVED_LAT, MOVED_LON, 10.0, approximate = false))
        click(Tags.PICKER_MY_LOCATION)
        waitFor(MAP_TIMEOUT) {
            val target = compose.runOnIdle { MapDebug.probe?.camera()?.target }
            android.util.Log.i(TAG, "camera at $target")
            target?.let { abs(it.latitude - MOVED_LAT) < 0.001 } == true
        }
        Thread.sleep(SETTLE_MS)
        val cell = stateOf(Tags.PICKER_CELL)
        val before = compose.runOnIdle { MapDebug.probe!!.camera() }
        val readout = textOf(Tags.PICKER_READOUT)
        android.util.Log.i(TAG, "before: $before, $readout, view ${compose.runOnIdle { MapDebug.probe!!.viewSize() }}")

        val died = object : ViewModelStoreOwner {
            override val viewModelStore = ViewModelStore()
        }
        store = died
        restoration.emulateSavedInstanceStateRestore()
        waitForTag(Tags.PICKER)
        waitFor(MAP_TIMEOUT) { compose.runOnIdle { MapDebug.probe?.camera() } != null }
        Thread.sleep(SETTLE_MS)
        val after = compose.runOnIdle { MapDebug.probe!!.camera() }
        android.util.Log.i(TAG, "after: $after, ${textOf(Tags.PICKER_READOUT)}, view ${compose.runOnIdle { MapDebug.probe!!.viewSize() }}")
        assertEquals(readout, textOf(Tags.PICKER_READOUT))
        // The saved center is the view's middle pixel, so a pixel or two at this zoom.
        val pixels = 2 * 360.0 / (256 * Math.pow(2.0, before.zoom))
        assertEquals(before.target.latitude, after.target.latitude, pixels)
        assertEquals(before.target.longitude, after.target.longitude, pixels)
        assertEquals(before.zoom, after.zoom, 0.05)
        assertEquals(cell, stateOf(Tags.PICKER_CELL))
        compose.runOnUiThread { died.viewModelStore.clear() }
    }

    /**
     * On the staged radio (off the mesh) Use this phone's position is
     * offered: with approximate location it writes nothing and shows the
     * Allow line (P4-D16); with precise it writes the fix and its height.
     * The altitude box asks for a keyboard with a minus (P4-D30).
     */
    @Test
    fun useThisPhonesPositionNeedsPreciseLocation() {
        val runtime = runtime()
        val target = companionTarget(runtime)
        val probe = probe(runtime, target)
        handPlaced(probe) { read(probe, UlcpManageCategory.IDENTITY) }
        location.grant.value = LocationGrant.Approximate
        location.readings.tryEmit(PhoneFix(FIX_LAT, FIX_LON, 5.0, approximate = false, altitudeMeters = FIX_ALT))
        show(runtime, Destination.Settings, companion(runtime, UlcpManageCategory.IDENTITY))
        waitForTag(Tags.MANAGE_USE_PHONE)

        click(Tags.MANAGE_USE_PHONE)
        waitForTag(Tags.MANAGE_ALLOW_PRECISE)
        assertTrue(present(Tags.MANAGE_ALLOW))
        assertFalse("nothing written", present(Tags.MANAGE_APPLY))

        location.grant.value = LocationGrant.Precise
        click(Tags.MANAGE_USE_PHONE)
        waitForTag(Tags.MANAGE_APPLY)
        assertFalse(present(Tags.MANAGE_ALLOW_PRECISE))
        val latitude = NumberEntry(locale).decimal(editable(Tags.MANAGE_LATITUDE))
        assertTrue(latitude is NumberEntry.Reading.Value && abs(latitude.value - FIX_LAT) < 0.01)
        val identity = identityDraft(probe)!!
        val altitudeTag = Tags.manageProperty(identity.altitudeM.propertyId)
        // The box shows the phone's altitude in the reader's unit (P5-D13); typed, it is stored in meters.
        val height = FieldUnit.height(locale)
        assertEquals(NumberEntry(locale).text(Lengths.shown(Math.round(FIX_ALT), height)), editable(altitudeTag))
        val spoken = compose.onNodeWithTag(altitudeTag).fetchSemanticsNode().config[SemanticsProperties.ContentDescription].single()
        assertEquals(text(R.string.manage_number_label, text(R.string.manage_identity_altitude), height.spokenName(context.resources)), spoken)

        SignedNumberInputs.lastInputType = null
        compose.onNodeWithTag(altitudeTag).performScrollTo().performClick()
        waitFor { SignedNumberInputs.lastInputType != null }
        val type = SignedNumberInputs.lastInputType!!
        assertTrue("signed: $type", type and InputType.TYPE_NUMBER_FLAG_SIGNED != 0)
        compose.onNodeWithTag(altitudeTag).performTextReplacement("")
        compose.onNodeWithTag(altitudeTag).performTextInput("-12")
        waitFor { editable(altitudeTag) == "-12" }

        click(Tags.MANAGE_APPLY)
        waitFor { identityDraft(probe)?.altitudeM?.reported == Lengths.stored(-12, height) && !probe.view.value.busy }
        probe.release()
    }

    // --- Time ---------------------------------------------------------------

    /**
     * The staged radio's Time: Set from this phone sets an unset clock;
     * the zone list searches by city and hands its choice back as an edit;
     * Use this phone's time zone puts the phone's back.
     */
    @Test
    fun theZoneListAndThePhonesZone() {
        val runtime = runtime()
        val target = companionTarget(runtime)
        val probe = probe(runtime, target)
        show(runtime, Destination.Settings, companion(runtime, UlcpManageCategory.TIME))
        waitFor { probe.view.value.readings[UlcpManageCategory.TIME]?.isFresh == true && !probe.view.value.busy }
        // The staged device keeps the host's clock, so no unset or skewed clock can be staged:
        // Set from this phone is checked by its write being answered with a fresh reading
        // that is set and within Drift's 2 s.
        val timeId = com.voria.umsh.features.remotemanagement.PropertyIds.all.time
        val before = probe.view.value.readings[UlcpManageCategory.TIME]!!.receivedAtMs.getValue(timeId)
        click(Tags.MANAGE_TIME_SET)
        waitFor { (probe.view.value.readings[UlcpManageCategory.TIME]?.receivedAtMs?.get(timeId) ?: 0L) > before && !probe.view.value.busy }
        val after = probe.view.value.readings[UlcpManageCategory.TIME]!!
        val epoch = after.properties.time!!.epochSeconds!!.toLong()
        assertTrue("device time ${epoch}s at ${after.receivedAtMs.getValue(timeId)}ms", abs(epoch * 1000 - after.receivedAtMs.getValue(timeId)) < 2_000)
        waitFor { !shows(text(R.string.manage_time_not_set)) }
        assertFalse(present(Tags.MANAGE_TIME_DRIFT))

        val denver = zoneRule("America/Denver")!!
        val phone = PhoneZone.rule()
        val wanted = if (phone == denver) zoneRule("Asia/Tokyo")!! else denver
        val city = if (wanted == denver) "Denver" else "Tokyo"
        click(Tags.MANAGE_TIME_ZONE)
        waitForTag(Tags.MANAGE_ZONES)
        waitForTag(Tags.manageZone(0))
        compose.onNodeWithTag(Tags.MANAGE_ZONE_SEARCH).performTextInput(city)
        waitFor { compose.onAllNodes(hasText(city, substring = true) and hasAnyAncestor(hasTestTag(Tags.manageZone(0))), useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty() }
        assertFalse(present(Tags.manageZone(3)))
        compose.onNodeWithTag(Tags.manageZone(0)).performClick()
        waitFor { !present(Tags.MANAGE_ZONES) }
        waitForTag(Tags.MANAGE_APPLY)
        click(Tags.MANAGE_APPLY)
        waitFor { timeDraft(probe)?.tzRule?.reported == wanted && !probe.view.value.busy }

        click(Tags.MANAGE_TIME_USE_PHONE_ZONE)
        waitForTag(Tags.MANAGE_APPLY)
        click(Tags.MANAGE_APPLY)
        waitFor { timeDraft(probe)?.tzRule?.reported == phone && !probe.view.value.busy }
        waitFor { !present(Tags.MANAGE_TIME_USE_PHONE_ZONE) }
        probe.release()
    }

    /**
     * The zone list's city names come from the phone's own locale data
     * (L-1), joined in the app's language, and are what search reads.
     */
    @Test
    fun zoneCitiesAreInTheReadersLanguage() {
        val german = Locale.GERMAN
        val arabic = Locale.forLanguageTag("ar")
        assertEquals("Wien", CityNames.icu(german).city("Europe/Vienna"))
        assertEquals("فيينا", CityNames.icu(arabic).city("Europe/Vienna"))
        assertEquals(null, CityNames.icu(german).city("Etc/GMT+5"))
        val germanJoin = ListJoin.of(context.resources).join(listOf("Berlin", "Wien"))
        val arabicJoin = ListJoin.of(context.resources).join(listOf("برلين", "فيينا"))
        // Joined in the app's language (English), whatever the phone's: no "und", no "و".
        assertEquals(text(R.string.list_join_pair, "Berlin", "Wien"), germanJoin)
        assertEquals(text(R.string.list_join_pair, "برلين", "فيينا"), arabicJoin)
        val zones = TimeZoneList.all(german, join = ListJoin.of(context.resources))
        val vienna = zones.first { "Wien" in it.cities }
        assertTrue(vienna.citiesText!!.contains("Wien"))
        assertTrue(vienna.matches("wien", german))
    }

    private companion object {
        const val TAG = "ManageEditorsTest"
        const val TIMEOUT = 30_000L
        const val MAP_TIMEOUT = 20_000L
        const val QUIET_MS = 2_000L
        const val SETTLE_MS = 1_000L
        const val CONFIRM_WAIT_MS = 3_000L

        /** Below the staged devices' 150 MHz floor. */
        const val REFUSED_KHZ = 100_000L

        /** About 5%, off the picker's list. */
        const val OFF_LIST_LIMIT = 3_276L

        /** 20 kHz: no LoRa bandwidth the picker offers. */
        const val OFF_LIST_BANDWIDTH = 20_000L

        /** A precision in the middle of the ones the core sizes. */
        val PRECISION: Int get() = SharedPrecision.core.sizes.let { it[it.size / 2].precision.toInt() }
        const val FIX_LAT = 38.9241
        const val FIX_LON = -120.0442
        const val FIX_ALT = 2_120.4
        const val MOVED_LAT = 38.8
        const val MOVED_LON = -120.2

        val TALLAC = MobileIdentity.unlock(ByteArray(32) { 0x22 }).use { it.publicIdentity().canonicalAddress }
    }
}
