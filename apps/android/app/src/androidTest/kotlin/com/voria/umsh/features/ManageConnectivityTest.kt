package com.voria.umsh.features

import android.Manifest
import android.content.ClipboardManager
import android.os.Build
import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.assertHasClickAction
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.assertIsOn
import androidx.compose.ui.test.assertTextContains
import androidx.compose.ui.test.hasAnyAncestor
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.longClick
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onFirst
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.performTextReplacement
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.test.printToLog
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
import com.voria.umsh.app.TestWindows
import com.voria.umsh.app.UmshKey
import com.voria.umsh.app.UmshShell
import com.voria.umsh.app.rememberShellState
import com.voria.umsh.app.stagedAir
import com.voria.umsh.core.MobileApplyWarning
import com.voria.umsh.core.MobileDraftKind
import com.voria.umsh.core.MobileIdentity
import com.voria.umsh.core.MobileKeyTable
import com.voria.umsh.core.MobileManagementDraft
import com.voria.umsh.core.MobileManagementLink
import com.voria.umsh.core.UlcpManageCategory
import com.voria.umsh.core.inspectPublicIdentityBytes
import com.voria.umsh.designsystem.LocalWindowOverride
import com.voria.umsh.designsystem.UmshTheme
import com.voria.umsh.features.peers.PeerFilter
import com.voria.umsh.features.remotemanagement.BluetoothContent
import com.voria.umsh.features.remotemanagement.CategoryPage
import com.voria.umsh.features.remotemanagement.EditorText
import com.voria.umsh.features.remotemanagement.Editing
import com.voria.umsh.features.remotemanagement.ManageTarget
import com.voria.umsh.features.remotemanagement.ManagedDeviceLease
import com.voria.umsh.features.remotemanagement.ManagementScaffold
import com.voria.umsh.features.remotemanagement.PropertyIds
import com.voria.umsh.services.radio.AdministeredNow
import com.voria.umsh.services.radio.StagedAdministeredDevices
import java.time.Instant
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test

/**
 * Remote management III (P4i): Bluetooth, Wi-Fi with its Join, Edit and
 * Add network dialogs, Network, Bridge and Peer nodes, over the staged
 * air. Tallac Ridge is across the mesh, with a Wi-Fi station, both IP
 * families, a bridge client and the local network's IP multicast group; a probe lease
 * of the test's own reads what the device holds beside the page.
 */
class ManageConnectivityTest {
    @get:Rule(order = 0) val fresh = FreshHostRule()

    @get:Rule(order = 1) val compose = createAndroidComposeRule<ComponentActivity>()

    private lateinit var shell: ShellState

    private val instrumentation get() = InstrumentationRegistry.getInstrumentation()
    private val context get() = instrumentation.targetContext

    @Before
    fun noNotificationAsk() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            instrumentation.uiAutomation.grantRuntimePermission(context.packageName, Manifest.permission.POST_NOTIFICATIONS)
        }
        runBlocking { fresh.host.preferences.setNotificationsAsked() }
    }

    private fun runtime(scanOnly: Boolean = false): AppRuntime = runBlocking {
        fresh.host.preferences.setFallbackScheme(true)
        fresh.host.preferences.setStagingWifiScanOnly(scanOnly)
        fresh.host.ensureRuntime(staging = true)
        val ready = withTimeout(TIMEOUT) { fresh.host.state.first { it is HostState.Ready } } as HostState.Ready
        val runtime = ready.runtime
        withTimeout(TIMEOUT) { runtime.radio.first { it?.carriesThisPhone == true && it.provisioning != null } }
        withTimeout(TIMEOUT) { runtime.appState.first { state -> state?.peers?.any { it.address == TALLAC } == true } }
        runtime
    }

    private fun show(runtime: AppRuntime, category: UlcpManageCategory) {
        val target = ManageTarget.Peer(TALLAC)
        val keys = listOf(
            UmshKey.PeerPage(TALLAC, Destination.Peers),
            UmshKey.ManageDevice(target, Destination.Peers),
            UmshKey.ManageCategory(target, category, Destination.Peers),
        )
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

    private fun waitForTag(tag: String, timeout: Long = TIMEOUT) = waitFor(timeout) { present(tag) }

    private fun text(id: Int, vararg args: Any) = context.getString(id, *args)

    private fun shows(text: String) = compose.onAllNodes(hasText(text, substring = true), useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty()

    private fun errorOf(tag: String): String? =
        compose.onAllNodesWithTag(tag).fetchSemanticsNodes().firstOrNull()?.config?.getOrNull(SemanticsProperties.Error)

    private fun enabled(tag: String): Boolean =
        compose.onAllNodesWithTag(tag).fetchSemanticsNodes().firstOrNull()?.config?.getOrNull(SemanticsProperties.Disabled) == null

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

    private fun longPress(tag: String) {
        waitForTag(tag)
        val node = compose.onNodeWithTag(tag)
        runCatching { node.performScrollTo() }
        node.performTouchInput { longClick() }
    }

    private fun probe(runtime: AppRuntime): ManagedDeviceLease = runBlocking { runtime.openManagement(ManageTarget.Peer(TALLAC)).await() }

    private fun idle(probe: ManagedDeviceLease) = waitFor { !probe.view.value.busy }

    /** Refresh on a page across the mesh, until [category] has read. */
    private fun refreshed(probe: ManagedDeviceLease, category: UlcpManageCategory) {
        click(Tags.MANAGE_REFRESH)
        waitFor { probe.view.value.readings[category]?.isFresh == true && !probe.view.value.busy }
    }

    private fun reread(probe: ManagedDeviceLease, category: UlcpManageCategory) = runBlocking {
        withTimeout(TIMEOUT) { probe.refreshCategory(category).await() }
    }

    private fun properties(probe: ManagedDeviceLease, category: UlcpManageCategory) = probe.view.value.readings[category]?.properties

    // --- Bluetooth -----------------------------------------------------------

    /**
     * Board 1 over the mesh: the pairing rows; opening pairing asks with
     * "Turn on pairing mode"; turning Bluetooth off asks nothing (the mesh
     * is not this link); Clear pairings confirms with the other-link
     * message for its count, then for an unknown count once cleared.
     */
    @Test
    fun bluetoothOverTheMesh() {
        val runtime = runtime()
        val probe = probe(runtime)
        show(runtime, UlcpManageCategory.BLUETOOTH)
        refreshed(probe, UlcpManageCategory.BLUETOOTH)
        val ids = PropertyIds.all
        val paired = properties(probe, UlcpManageCategory.BLUETOOTH)!!.bleBondCount!!.toInt()
        assertTrue("the staged device holds pairings", paired > 0)
        waitForTag(Tags.MANAGE_BLUETOOTH_PAIRED)
        assertTrue(present(Tags.MANAGE_BLUETOOTH_CONNECTED))
        // The simulated device's fixed address, on a row that copies it.
        compose.onNodeWithTag(Tags.MANAGE_BLUETOOTH_ADDRESS).performScrollTo()
            .assertTextContains("c2:55:4d:53:48:01", substring = true)
            .assertHasClickAction()

        // Opening pairing asks first, in iOS's words.
        click(Tags.manageProperty(ids.blePairing))
        waitForTag(Tags.MANAGE_APPLY)
        click(Tags.MANAGE_APPLY)
        waitForTag(Tags.CONFIRM_DIALOG)
        assertTrue(shows(text(R.string.manage_bluetooth_pairing_title)))
        assertTrue(shows(text(R.string.manage_bluetooth_pairing_body)))
        compose.onNodeWithTag(Tags.CONFIRM_ACTION).performClick()
        waitFor { properties(probe, UlcpManageCategory.BLUETOOTH)?.blePairing == true && !probe.view.value.busy }

        // Turning Bluetooth off over the mesh strands no link of this phone's: no question.
        click(Tags.manageProperty(ids.bleEnabled))
        waitForTag(Tags.MANAGE_APPLY)
        val review = (probe.draft(MobileDraftKind.BLUETOOTH) as MobileManagementDraft.Bluetooth).draft
            .let { probe.review(MobileManagementDraft.Bluetooth(it.copy(enabled = it.enabled.copy(value = false), pairing = it.pairing.copy(value = it.pairing.reported)))) }
        assertNull(review?.warning)
        click(Tags.MANAGE_APPLY)
        waitFor { properties(probe, UlcpManageCategory.BLUETOOTH)?.bleEnabled == false && !probe.view.value.busy }
        assertFalse(present(Tags.CONFIRM_DIALOG))
        click(Tags.manageProperty(ids.bleEnabled))
        click(Tags.MANAGE_APPLY)
        waitFor { properties(probe, UlcpManageCategory.BLUETOOTH)?.bleEnabled == true && !probe.view.value.busy }

        // Clear pairings: the count, then, once none are left, the unknown count's words.
        click(Tags.MANAGE_BLUETOOTH_CLEAR)
        waitForTag(Tags.CONFIRM_DIALOG)
        assertTrue(shows(text(R.string.manage_bluetooth_clear_title)))
        assertTrue(shows(context.resources.getQuantityString(R.plurals.manage_bluetooth_clear_other_link, paired, paired)))
        compose.onNodeWithTag(Tags.CONFIRM_ACTION).performClick()
        waitFor { !present(Tags.CONFIRM_DIALOG) }
        idle(probe)
        reread(probe, UlcpManageCategory.BLUETOOTH)
        waitFor { properties(probe, UlcpManageCategory.BLUETOOTH)?.bleBondCount?.toInt() == 0 }
        click(Tags.MANAGE_BLUETOOTH_CLEAR)
        waitForTag(Tags.CONFIRM_DIALOG)
        assertTrue(shows(text(R.string.manage_bluetooth_clear_other_link_unknown)))
        compose.onNodeWithTag(Tags.CONFIRM_CANCEL).performClick()
        probe.release()
    }

    /**
     * Over a device's own Bluetooth (a staged administered device, managed
     * with `usesBluetooth`): turning Bluetooth off asks "End this session",
     * and Clear pairings counts this phone among the phones forgotten.
     * Composed from the page's parts, since no page opens on an
     * administrative session before device setup (P4k).
     */
    @Test
    fun bluetoothOverAnAdministrativeSession() {
        val runtime = runtime()
        val devices = StagedAdministeredDevices(fresh.stagedAir, AdministeredNow())
        val linkId = devices.devices().first().linkId
        val session = runBlocking { withTimeout(TIMEOUT) { devices.attach(linkId, lazy = false) } }
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val device = runBlocking { runtime.core.manageAdministered(session.driver, runtime.core.phoneNodeKey(), true) }
        val lease = ManagedDeviceLease(device, scope, runtime.managedChanges)
        try {
            runBlocking {
                withTimeout(TIMEOUT) {
                    lease.loadCard().await()
                    lease.loadCategory(UlcpManageCategory.BLUETOOTH).await()
                }
            }
            assertEquals(MobileManagementLink.ADMINISTRATIVE, lease.view.value.record.link)
            val draft = mutableStateOf((lease.draft(MobileDraftKind.BLUETOOTH) as MobileManagementDraft.Bluetooth) as MobileManagementDraft)
            compose.setContent {
                UmshTheme(fallbackScheme = true) { AdministeredBluetooth(lease, draft) }
            }
            waitForTag(Tags.manageProperty(PropertyIds.all.bleEnabled))
            click(Tags.manageProperty(PropertyIds.all.bleEnabled))
            waitForTag(Tags.MANAGE_APPLY)
            assertEquals(MobileApplyWarning.DISABLES_BLUETOOTH, lease.review(draft.value)?.warning)
            click(Tags.MANAGE_APPLY)
            waitForTag(Tags.CONFIRM_DIALOG)
            assertTrue(shows(text(R.string.manage_bluetooth_end_session_title)))
            assertTrue(shows(text(R.string.manage_bluetooth_end_session_body)))
            compose.onNodeWithTag(Tags.CONFIRM_CANCEL).performClick()
            waitFor { !present(Tags.CONFIRM_DIALOG) }

            val paired = lease.view.value.readings[UlcpManageCategory.BLUETOOTH]!!.properties.bleBondCount!!.toInt()
            click(Tags.MANAGE_BLUETOOTH_CLEAR)
            waitForTag(Tags.CONFIRM_DIALOG)
            assertTrue(shows(context.resources.getQuantityString(R.plurals.manage_bluetooth_clear_this_link, paired, paired)))
            compose.onNodeWithTag(Tags.CONFIRM_CANCEL).performClick()
        } finally {
            lease.release()
            scope.cancel()
            session.close()
        }
    }

    /** The Bluetooth page's parts over [lease]: the chrome with its Apply warning, and the content. */
    @Composable
    private fun AdministeredBluetooth(lease: ManagedDeviceLease, draft: androidx.compose.runtime.MutableState<MobileManagementDraft>) {
        val view by lease.view.collectAsState()
        val review = lease.review(draft.value)
        ManagementScaffold(
            title = "Bluetooth",
            subtitle = null,
            onBack = null,
            view = view,
            onRefresh = null,
            onCancel = lease::cancel,
            onDismissProblem = lease::dismissProblem,
            tag = Tags.MANAGE_CATEGORY,
            editing = Editing(
                hasEdits = review?.hasEdits == true,
                hasProblems = false,
                warning = EditorText.warning(review?.warning, view.record.link),
                apply = { _ -> },
                discard = { },
                leaving = false,
                left = { },
            ),
        ) { padding ->
            Column(androidx.compose.ui.Modifier.padding(padding).verticalScroll(rememberScrollState())) {
                BluetoothContent(
                    CategoryPage(view, view.readings[UlcpManageCategory.BLUETOOTH], Instant.now(), draft.value, review),
                    onClear = { },
                    onEdit = { change -> draft.value = change(draft.value) },
                )
            }
        }
    }

    // --- Wi-Fi ---------------------------------------------------------------

    /**
     * Boards 2–3 on Tallac Ridge's station: nothing stored; a scan lists
     * Nearby; tapping one opens Join network, whose entry checks gate Join;
     * a security step-down; the joined network listed and current. Edit's
     * Save, Join automatically, tapping another stored network joins it,
     * Add hidden network, and Forget's confirmation.
     */
    @Test
    fun wifiOnTheStation() {
        val runtime = runtime()
        val probe = probe(runtime)
        show(runtime, UlcpManageCategory.WIFI)
        refreshed(probe, UlcpManageCategory.WIFI)
        val wifi = { properties(probe, UlcpManageCategory.WIFI) }
        // Start from nothing stored, whatever an earlier run left.
        wifi()?.wifiNetworks.orEmpty().forEach { network -> runBlocking { probe.forgetNetwork(network.ssid).await() } }
        reread(probe, UlcpManageCategory.WIFI)
        waitForTag(Tags.MANAGE_WIFI_NO_NETWORKS)
        assertTrue(present(Tags.manageProperty(PropertyIds.all.wifiEnabled)))
        // A station that is off refuses to scan: turn it on, which asks nothing over the mesh.
        if (wifi()?.wifiEnabled != true) {
            click(Tags.manageProperty(PropertyIds.all.wifiEnabled))
            click(Tags.MANAGE_APPLY)
            waitFor { wifi()?.wifiEnabled == true && !probe.view.value.busy }
            assertFalse(present(Tags.CONFIRM_DIALOG))
        }

        // Scan: Nearby fills from what the device hears.
        assertTrue(shows(text(R.string.manage_wifi_scan)))
        click(Tags.MANAGE_WIFI_SCAN)
        waitFor { probe.view.value.record.heardNetworks.isNotEmpty() && !probe.view.value.busy }
        waitForTag(Tags.manageWifiHeard(0))
        assertTrue(shows(text(R.string.manage_wifi_scan_again)))
        val heard = probe.view.value.record.heardNetworks
        val office = heard.indexOfFirst { it.result.ssid.contentEquals(OFFICE) }
        assertTrue("Field Office heard: ${heard.map { String(it.result.ssid) }}", office >= 0)

        // Join network: the name, Minimum security, a password; the checks gate Join.
        click(Tags.manageWifiHeard(office))
        waitForTag(Tags.MANAGE_WIFI_DIALOG)
        waitForTag(Tags.MANAGE_WIFI_PASSWORD)
        assertTrue(shows("Field Office"))
        assertTrue(shows(text(R.string.manage_wifi_password_kept)))
        waitFor { present(Tags.MANAGE_WIFI_SUBMIT) }
        assertFalse("Join before a password", enabled(Tags.MANAGE_WIFI_SUBMIT))
        // The plan offers what the network does; WPA2 is the one with a length to check.
        assertTrue(shows(text(R.string.manage_wifi_security_wpa3)))
        pick(Tags.MANAGE_WIFI_SECURITY, text(R.string.manage_wifi_security_wpa2))
        compose.onNodeWithTag(Tags.MANAGE_WIFI_PASSWORD).performTextInput("short")
        waitFor { errorOf(Tags.MANAGE_WIFI_PASSWORD) == text(R.string.manage_wifi_entry_credential_invalid) }
        assertFalse("Join with a password too short", enabled(Tags.MANAGE_WIFI_SUBMIT))
        compose.onNodeWithTag(Tags.MANAGE_WIFI_PASSWORD).performTextReplacement("fieldwork")
        waitFor { enabled(Tags.MANAGE_WIFI_SUBMIT) && errorOf(Tags.MANAGE_WIFI_PASSWORD) == null }
        click(Tags.MANAGE_WIFI_SUBMIT)
        // A device that cannot use the strongest mode steps the picker down; Join again.
        waitFor(JOIN_TIMEOUT) { !present(Tags.MANAGE_WIFI_DIALOG) || errorOf(Tags.MANAGE_WIFI_PASSWORD) != null }
        if (present(Tags.MANAGE_WIFI_DIALOG)) {
            android.util.Log.i(TAG, "join refused: ${errorOf(Tags.MANAGE_WIFI_PASSWORD)}")
            click(Tags.MANAGE_WIFI_SUBMIT)
            waitFor(JOIN_TIMEOUT) { !present(Tags.MANAGE_WIFI_DIALOG) }
        }
        idle(probe)
        reread(probe, UlcpManageCategory.WIFI)
        waitFor { wifi()?.wifiNetworks?.any { it.ssid.contentEquals(OFFICE) } == true }
        waitForTag(Tags.manageWifiNetwork(0))
        waitFor { wifi()?.wifiNetwork?.contentEquals(OFFICE) == true }
        waitForTag(Tags.MANAGE_WIFI_CURRENT)
        // The station connects after the join answers; read again until it says so.
        waitFor(JOIN_TIMEOUT) {
            if (wifi()?.wifiLink?.state?.toInt() != 2) reread(probe, UlcpManageCategory.WIFI)
            wifi()?.wifiLink?.state?.toInt() == 2 && shows(text(R.string.manage_wifi_link_up))
        }

        // Add hidden network: a name field; the hidden network joins with its own password.
        click(Tags.MANAGE_WIFI_ADD_HIDDEN)
        waitForTag(Tags.MANAGE_WIFI_NAME)
        assertTrue(shows(text(R.string.manage_wifi_add_title)))
        compose.onNodeWithTag(Tags.MANAGE_WIFI_NAME).performTextInput("Back Room")
        waitForTag(Tags.MANAGE_WIFI_PASSWORD)
        compose.onNodeWithTag(Tags.MANAGE_WIFI_PASSWORD).performTextInput("backroom")
        waitFor { enabled(Tags.MANAGE_WIFI_SUBMIT) }
        click(Tags.MANAGE_WIFI_SUBMIT)
        waitFor(JOIN_TIMEOUT) { !present(Tags.MANAGE_WIFI_DIALOG) || errorOf(Tags.MANAGE_WIFI_PASSWORD) != null }
        if (present(Tags.MANAGE_WIFI_DIALOG)) {
            click(Tags.MANAGE_WIFI_SUBMIT)
            waitFor(JOIN_TIMEOUT) { !present(Tags.MANAGE_WIFI_DIALOG) }
        }
        idle(probe)
        reread(probe, UlcpManageCategory.WIFI)
        waitFor { wifi()?.wifiNetworks?.size == 2 }
        waitForTag(Tags.manageWifiNetwork(1))
        assertTrue(shows(text(R.string.manage_wifi_hidden)))

        // Tapping the stored network that is not current joins it.
        val other = wifi()!!.wifiNetworks!!.indexOfFirst { !it.ssid.contentEquals(wifi()!!.wifiNetwork ?: ByteArray(0)) }
        val otherSsid = wifi()!!.wifiNetworks!![other].ssid
        click(Tags.manageWifiNetwork(other))
        idle(probe)
        reread(probe, UlcpManageCategory.WIFI)
        waitFor { wifi()?.wifiNetwork?.contentEquals(otherSsid) == true }

        // Edit…: Save only once something changed; Join automatically off reads on the row.
        val officeAt = wifi()!!.wifiNetworks!!.indexOfFirst { it.ssid.contentEquals(OFFICE) }
        click(Tags.manageWifiOptions(officeAt))
        waitForTag(Tags.MANAGE_WIFI_MENU)
        assertTrue(present(Tags.MANAGE_WIFI_MENU_EDIT) && present(Tags.MANAGE_WIFI_MENU_AUTO_JOIN) && present(Tags.MANAGE_WIFI_MENU_FORGET))
        compose.onNodeWithTag(Tags.MANAGE_WIFI_MENU_EDIT).performClick()
        waitForTag(Tags.MANAGE_WIFI_DIALOG)
        assertTrue(shows(text(R.string.manage_wifi_edit_title)))
        waitForTag(Tags.MANAGE_WIFI_AUTO_JOIN)
        assertFalse("Save with nothing changed", enabled(Tags.MANAGE_WIFI_SUBMIT))
        // The stored password stays unless one is typed: the empty field says so once in focus.
        compose.onNodeWithTag(Tags.MANAGE_WIFI_PASSWORD).performClick()
        waitFor { shows(text(R.string.manage_wifi_password_unchanged)) }
        click(Tags.MANAGE_WIFI_AUTO_JOIN)
        waitFor { enabled(Tags.MANAGE_WIFI_SUBMIT) }
        click(Tags.MANAGE_WIFI_SUBMIT)
        waitFor(JOIN_TIMEOUT) { !present(Tags.MANAGE_WIFI_DIALOG) }
        idle(probe)
        reread(probe, UlcpManageCategory.WIFI)
        waitFor { wifi()?.wifiNetworks?.firstOrNull { it.ssid.contentEquals(OFFICE) }?.autoJoin == false }
        waitFor { shows(text(R.string.manage_wifi_joins_when_chosen)) }

        // Join automatically from the menu turns it back on.
        click(Tags.manageWifiOptions(officeAt))
        click(Tags.MANAGE_WIFI_MENU_AUTO_JOIN)
        idle(probe)
        reread(probe, UlcpManageCategory.WIFI)
        waitFor { wifi()?.wifiNetworks?.firstOrNull { it.ssid.contentEquals(OFFICE) }?.autoJoin == true }

        // Forget…: its confirmation, then gone; Cancel first keeps it.
        click(Tags.manageWifiOptions(officeAt))
        click(Tags.MANAGE_WIFI_MENU_FORGET)
        waitForTag(Tags.CONFIRM_DIALOG)
        assertTrue(shows(text(R.string.manage_wifi_forget_title)))
        assertTrue(shows(text(R.string.manage_wifi_forget_body)))
        compose.onNodeWithTag(Tags.CONFIRM_CANCEL).performClick()
        waitFor { !present(Tags.CONFIRM_DIALOG) }
        assertEquals(2, wifi()?.wifiNetworks?.size)
        click(Tags.manageWifiOptions(officeAt))
        click(Tags.MANAGE_WIFI_MENU_FORGET)
        waitForTag(Tags.CONFIRM_DIALOG)
        compose.onNodeWithTag(Tags.CONFIRM_ACTION).performClick()
        idle(probe)
        reread(probe, UlcpManageCategory.WIFI)
        waitFor { wifi()?.wifiNetworks?.none { it.ssid.contentEquals(OFFICE) } == true }
        probe.release()
    }

    /** A device that can only scan (`wifiScanOnly`): Nearby alone; Scan asks and the rows come; they open nothing. */
    @Test
    fun wifiScanOnly() {
        val runtime = runtime(scanOnly = true)
        val probe = probe(runtime)
        show(runtime, UlcpManageCategory.WIFI)
        refreshed(probe, UlcpManageCategory.WIFI)
        assertFalse(probe.view.value.record.supportsWifiStation)
        waitForTag(Tags.MANAGE_WIFI_SCAN)
        assertFalse(present(Tags.manageProperty(PropertyIds.all.wifiEnabled)))
        assertFalse(present(Tags.MANAGE_WIFI_ADD_HIDDEN))
        assertFalse(present(Tags.MANAGE_WIFI_NO_NETWORKS))
        assertTrue(shows(text(R.string.manage_wifi_section_nearby)))
        click(Tags.MANAGE_WIFI_SCAN)
        waitFor { probe.view.value.record.heardNetworks.isNotEmpty() && !probe.view.value.busy }
        waitForTag(Tags.manageWifiHeard(0))
        assertTrue(shows("Field Office"))
        // Again: the scan is asked anew and the rows stay.
        click(Tags.MANAGE_WIFI_SCAN)
        idle(probe)
        waitForTag(Tags.manageWifiHeard(0))
        compose.onNodeWithTag(Tags.manageWifiHeard(0)).performClick()
        compose.waitForIdle()
        assertFalse("a scan-only device joins nothing", present(Tags.MANAGE_WIFI_DIALOG))
        probe.release()
    }

    // --- Network -------------------------------------------------------------

    /**
     * Board 4 on Tallac Ridge: each family's status and segmented method;
     * Static adds Address, Prefix length and Router, each with its own
     * problem; a resolver's problem; Apply over the mesh asks first, and
     * Automatic goes back without asking.
     */
    @Test
    fun networkMethodsAndFieldProblems() {
        val runtime = runtime()
        val probe = probe(runtime)
        show(runtime, UlcpManageCategory.NETWORK)
        refreshed(probe, UlcpManageCategory.NETWORK)
        waitForTag(Tags.MANAGE_V4_STATUS)
        assertTrue(present(Tags.MANAGE_V6_STATUS))
        waitForTag(Tags.MANAGE_V4_METHOD)
        assertTrue(present(Tags.MANAGE_V6_METHOD))
        // A repeater bridges its local network, so the IP multicast group is under Bridge, not here.
        assertFalse("no local network group on a repeater", present(Tags.MANAGE_NETWORK_GROUP))
        val network = { (probe.draft(MobileDraftKind.NETWORK) as MobileManagementDraft.Network).draft }
        if (network().v4Method.reported == 2L) {
            click(Tags.manageIpMethod(true, 1))
            click(Tags.MANAGE_APPLY)
            waitFor { network().v4Method.reported == 1L && !probe.view.value.busy }
        }
        assertFalse(present(Tags.MANAGE_V4_ADDRESS))

        click(Tags.manageIpMethod(true, 2))
        waitForTag(Tags.MANAGE_V4_ADDRESS)
        assertTrue(present(Tags.MANAGE_V4_PREFIX) && present(Tags.MANAGE_V4_ROUTER))
        compose.onNodeWithTag(Tags.MANAGE_V4_ADDRESS).performScrollTo().performTextReplacement("300.1.2.3")
        waitFor { errorOf(Tags.MANAGE_V4_ADDRESS) == text(R.string.manage_field_address_invalid) }
        compose.onNodeWithTag(Tags.MANAGE_V4_ADDRESS).performTextReplacement("192.168.4.37")
        compose.onNodeWithTag(Tags.MANAGE_V4_PREFIX).performScrollTo().performTextReplacement("24")
        compose.onNodeWithTag(Tags.MANAGE_V4_ROUTER).performScrollTo().performTextReplacement("not a router")
        waitFor { errorOf(Tags.MANAGE_V4_ROUTER) == text(R.string.manage_field_gateway_invalid) }
        compose.onNodeWithTag(Tags.MANAGE_V4_ROUTER).performTextReplacement("192.168.4.1")
        waitFor { errorOf(Tags.MANAGE_V4_ADDRESS) == null && errorOf(Tags.MANAGE_V4_ROUTER) == null }

        // A resolver that is not an address.
        click(Tags.MANAGE_DNS_ADD)
        val last = network().dns.value.size.coerceAtLeast(1) - 1
        waitForTag(Tags.manageResolver(last))
        compose.onNodeWithTag(Tags.manageResolver(last)).performScrollTo().performTextInput("nowhere")
        waitForTag(Tags.MANAGE_DNS_PROBLEM)
        assertTrue(shows(text(R.string.manage_field_resolver_invalid)))
        click(Tags.manageResolverRemove(last))
        waitFor { !present(Tags.MANAGE_DNS_PROBLEM) }

        // Over the mesh, a move onto a static address asks first.
        click(Tags.MANAGE_APPLY)
        waitForTag(Tags.CONFIRM_DIALOG)
        assertTrue(shows(text(R.string.manage_network_static_title)))
        assertTrue(shows(text(R.string.manage_network_static_body)))
        compose.onNodeWithTag(Tags.CONFIRM_ACTION).performClick()
        waitFor { network().v4Method.reported == 2L && !probe.view.value.busy }

        // Back to Automatic, which asks nothing.
        click(Tags.manageIpMethod(true, 1))
        click(Tags.MANAGE_APPLY)
        waitFor { network().v4Method.reported == 1L && !probe.view.value.busy }
        assertFalse(present(Tags.CONFIRM_DIALOG))
        probe.release()
    }

    // --- Bridge ---------------------------------------------------------------

    /** Board 5 on Tallac Ridge: the server's field problems, the connection, and Copy device identity. */
    @Test
    fun bridgeFieldProblemsAndIdentity() {
        val runtime = runtime()
        val probe = probe(runtime)
        show(runtime, UlcpManageCategory.BRIDGE)
        refreshed(probe, UlcpManageCategory.BRIDGE)
        val draft = (probe.draft(MobileDraftKind.BRIDGE) as MobileManagementDraft.Bridge).draft
        waitForTag(Tags.MANAGE_BRIDGE_STATUS)
        waitForTag(Tags.MANAGE_BRIDGE_NODE)
        val repeats = properties(probe, UlcpManageCategory.BRIDGE)!!.repeaterMode!!.toInt() != 0
        assertTrue(shows(text(if (repeats) R.string.manage_bridge_node_repeater else R.string.manage_bridge_node_leaf)))
        assertTrue("both bridges, told apart", shows(text(R.string.manage_bridge_section_server)))

        val host = Tags.manageProperty(draft.host.propertyId)
        compose.onNodeWithTag(host).performScrollTo().performTextReplacement("not a host!")
        waitFor { errorOf(host) == text(R.string.manage_field_host_invalid) }
        val key = Tags.manageProperty(draft.serverKey.propertyId)
        compose.onNodeWithTag(key).performScrollTo().performTextReplacement("not a key")
        waitFor { errorOf(key) == text(R.string.manage_field_server_key_invalid) }
        val group = Tags.MANAGE_BRIDGE_GROUP
        compose.onNodeWithTag(group).performScrollTo().performTextReplacement("::not a group::")
        waitFor { errorOf(group) == text(R.string.manage_field_group_invalid) }
        compose.onNodeWithTag(host).performScrollTo().performTextReplacement("bridge.example.net")
        compose.onNodeWithTag(key).performScrollTo().performTextReplacement("")
        compose.onNodeWithTag(group).performScrollTo().performTextReplacement("")
        waitFor { errorOf(host) == null && errorOf(key) == null && errorOf(group) == null }

        // Copy device identity: the device's own address, as the clipboard holds it.
        val expected = inspectPublicIdentityBytes(properties(probe, UlcpManageCategory.BRIDGE)!!.devKey!!).canonicalAddress
        assertEquals(TALLAC, expected)
        click(Tags.MANAGE_BRIDGE_COPY)
        compose.waitForIdle()
        var copied: String? = null
        compose.runOnUiThread {
            copied = context.getSystemService(ClipboardManager::class.java).primaryClip?.getItemAt(0)?.text?.toString()
        }
        assertEquals(expected, copied)
        assertTrue(shows(text(R.string.manage_bridge_authorize)))
        probe.release()
    }

    // --- Peer nodes -------------------------------------------------------------

    /** The addresses of the saved nodes a picker offers, other than Tallac Ridge itself. */
    private fun offered(runtime: AppRuntime): List<String> =
        runtime.appState.value!!.peers.filter { it.isSaved && it.address != TALLAC && !it.isCompanionRadio }.map { it.address }

    /** Chooses [addresses] in the picker the row [add] opens, with no filter on, and adds them. */
    private fun addThroughPicker(add: String, addresses: List<String>) {
        click(add)
        waitForTag(Tags.NODE_PICKER_LIST)
        choose(addresses)
        compose.onNodeWithTag(Tags.NODE_PICKER_ADD).performClick()
        waitFor { !present(Tags.NODE_PICKER) }
    }

    private fun choose(addresses: List<String>) {
        val people = Tags.peersFilter(PeerFilter.People.name)
        if (compose.onAllNodesWithTag(people).fetchSemanticsNodes().firstOrNull()?.config?.getOrNull(SemanticsProperties.Selected) == true) {
            compose.onNodeWithTag(people).performClick()
        }
        addresses.forEach { address ->
            compose.onNodeWithTag(Tags.NODE_PICKER_LIST).performScrollToNode(hasTestTag(Tags.nodePickerRow(address)))
            compose.onNodeWithTag(Tags.nodePickerRow(address)).performClick()
            waitForTag(Tags.nodePickerChip(address))
        }
    }

    /** Peer nodes over the mesh, read, with Peers emptied of whatever an earlier run left. */
    private fun peerNodes(runtime: AppRuntime, probe: ManagedDeviceLease) {
        show(runtime, UlcpManageCategory.PEER_NODES)
        refreshed(probe, UlcpManageCategory.PEER_NODES)
        waitFor { probe.view.value.record.administrators != null }
        if (probe.view.value.record.peers?.entries.orEmpty().isNotEmpty()) clearPeers(probe)
        waitFor { probe.view.value.record.peers?.entries?.isEmpty() == true }
    }

    private fun clearPeers(probe: ManagedDeviceLease) {
        runBlocking { withTimeout(TIMEOUT) { probe.setKeys(MobileKeyTable.PEERS, emptyList()).await() } }
        reread(probe, UlcpManageCategory.PEER_NODES)
    }

    /**
     * Tallac Ridge's lists: this phone heads the administrators with
     * nothing to do to it across the mesh, and stands dimmed beside Add
     * under Peers, which puts it there at once (no Apply). Two nodes chosen
     * together join Peers; a long press takes one off; an administrator
     * added is removable; and a tap opens a node's page.
     */
    @Test
    fun peerNodesAddAndRemove() {
        val runtime = runtime()
        val probe = probe(runtime)
        peerNodes(runtime, probe)
        val record = { probe.view.value.record }
        val peers = { record().peers?.entries.orEmpty() }
        val idle = { !probe.view.value.busy }
        val phone = record().administrators!!.entries.first { it.isThisPhone }
        assertFalse(phone.removable)
        assertFalse(present(Tags.managePeerNodesAddPhone("admins")))
        assertTrue(shows(text(R.string.manage_peer_nodes_phone_stays)))
        longPress(Tags.managePeerNodesPhone("admins"))
        compose.waitForIdle()
        assertFalse("This phone offers nothing across the mesh", present(Tags.MANAGE_PEER_NODE_MENU))
        assertFalse(present(Tags.MANAGE_APPLY))

        // This phone, missing from Peers, joins with one tap, and leaves again.
        click(Tags.managePeerNodesAddPhone("peers"))
        waitFor { peers().singleOrNull()?.isThisPhone == true && idle() }
        waitFor { !present(Tags.managePeerNodesAddPhone("peers")) }
        longPress(Tags.managePeerNodesPhone("peers"))
        waitForTag(Tags.MANAGE_PEER_NODE_REMOVE)
        assertFalse("This phone is not a node to open", present(Tags.MANAGE_PEER_NODE_OPEN))
        compose.onNodeWithTag(Tags.MANAGE_PEER_NODE_REMOVE).performClick()
        waitFor { peers().isEmpty() && idle() }
        waitForTag(Tags.managePeerNodesAddPhone("peers"))

        // Two saved nodes chosen together, sent at once.
        val two = offered(runtime).take(2)
        assertEquals(2, two.size)
        addThroughPicker(Tags.managePeerNodesAdd("peers"), two)
        waitFor { peers().size == 2 && idle() }
        waitForTag(Tags.managePeerNode("peers", 1))
        assertEquals(two.toSet(), peers().map { inspectPublicIdentityBytes(it.key).canonicalAddress }.toSet())
        assertFalse(present(Tags.MANAGE_APPLY))

        // Chosen already: shown as added, and not to be chosen again.
        click(Tags.managePeerNodesAdd("peers"))
        waitForTag(Tags.NODE_PICKER_LIST)
        assertFalse("the device is no peer of its own", present(Tags.nodePickerRow(TALLAC)))
        compose.onNodeWithTag(Tags.NODE_PICKER_LIST).performScrollToNode(hasTestTag(Tags.nodePickerRow(two[0])))
        compose.onNodeWithTag(Tags.nodePickerRow(two[0])).assertIsOn().assertIsNotEnabled()
        assertFalse(present(Tags.NODE_PICKER_BAR))
        compose.onNodeWithTag(Tags.DIALOG_CLOSE).performClick()
        waitFor { !present(Tags.NODE_PICKER) }

        // A long press takes one off.
        longPress(Tags.managePeerNode("peers", 0))
        waitForTag(Tags.MANAGE_PEER_NODE_MENU)
        assertTrue(present(Tags.MANAGE_PEER_NODE_OPEN))
        compose.onNodeWithTag(Tags.MANAGE_PEER_NODE_REMOVE).performClick()
        waitFor { peers().size == 1 && idle() }

        // An administrator added beside this phone is removable.
        val before = record().administrators!!.entries.size
        val newcomer = offered(runtime).first { address -> record().administrators!!.entries.none { inspectPublicIdentityBytes(it.key).canonicalAddress == address } }
        addThroughPicker(Tags.managePeerNodesAdd("admins"), listOf(newcomer))
        waitFor { record().administrators?.entries?.size == before + 1 && idle() }
        val name = runtime.appState.value!!.peers.first { it.address == newcomer }.let { it.alias ?: it.advertisedName }!!
        val index = (0 until before).first { compose.onAllNodes(hasTestTag(Tags.managePeerNode("admins", it)) and hasText(name)).fetchSemanticsNodes().isNotEmpty() }
        longPress(Tags.managePeerNode("admins", index))
        waitForTag(Tags.MANAGE_PEER_NODE_REMOVE)
        compose.onNodeWithTag(Tags.MANAGE_PEER_NODE_REMOVE).performClick()
        waitFor { record().administrators?.entries?.size == before && idle() }
        assertNotNull(record().administrators!!.entries.firstOrNull { it.isThisPhone })

        // A tap opens a listed node's page on the same stack.
        click(Tags.managePeerNode("peers", 0))
        waitFor { shell.stacks.getValue(Destination.Peers).last() is UmshKey.PeerPage }
        clearPeers(probe)
        probe.release()
    }

    /**
     * A node this phone has never heard of, by its address: found whatever
     * the filter, added without being saved here, and listed as unknown;
     * its tap records it, still unsaved, and opens its page.
     */
    @Test
    fun aStrangerIsAddedByAddress() {
        val runtime = runtime()
        val probe = probe(runtime)
        peerNodes(runtime, probe)
        assertTrue(runtime.appState.value!!.peers.none { it.address == STRANGER })
        click(Tags.managePeerNodesAdd("peers"))
        waitForTag(Tags.NODE_PICKER_LIST)
        compose.onNodeWithTag(Tags.NODE_PICKER_SEARCH).performTextReplacement(STRANGER)
        waitForTag(Tags.nodePickerRow(STRANGER))
        assertTrue(present(Tags.NODE_PICKER_NEW))
        compose.onNodeWithTag(Tags.nodePickerRow(STRANGER)).performClick()
        waitForTag(Tags.nodePickerChip(STRANGER))
        // Back clears the search and keeps the choice.
        compose.runOnUiThread { compose.activity.onBackPressedDispatcher.onBackPressed() }
        waitFor { !present(Tags.nodePickerRow(STRANGER)) }
        assertTrue(present(Tags.nodePickerChip(STRANGER)))
        compose.onNodeWithTag(Tags.NODE_PICKER_ADD).performClick()
        waitFor { probe.view.value.record.peers?.entries?.size == 1 && !probe.view.value.busy }

        val row = Tags.managePeerNode("peers", 0)
        waitForTag(row)
        assertTrue(shows(text(R.string.unknown_node)))
        assertTrue("choosing a node saves nothing", runtime.appState.value!!.peers.none { it.address == STRANGER })
        click(row)
        waitFor { (shell.stacks.getValue(Destination.Peers).last() as? UmshKey.PeerPage)?.address == STRANGER }
        assertFalse(runtime.appState.value!!.peers.first { it.address == STRANGER }.isSaved)
        clearPeers(probe)
        probe.release()
    }

    private companion object {
        const val TAG = "ManageConnectivityTest"
        const val TIMEOUT = 30_000L
        const val JOIN_TIMEOUT = 45_000L
        val OFFICE = "Field Office".toByteArray()
        val TALLAC = MobileIdentity.unlock(ByteArray(32) { 0x22 }).use { it.publicIdentity().canonicalAddress }

        /** No staged node is made from this seed. */
        val STRANGER = MobileIdentity.unlock(ByteArray(32) { 0x5d }).use { it.publicIdentity().canonicalAddress }
    }
}
