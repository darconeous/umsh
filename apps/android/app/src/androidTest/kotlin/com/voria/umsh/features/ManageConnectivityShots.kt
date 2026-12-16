package com.voria.umsh.features

import android.view.inputmethod.InputMethodManager
import androidx.activity.ComponentActivity
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.remember
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.performTextReplacement
import androidx.test.platform.app.InstrumentationRegistry
import com.voria.umsh.app.AppRuntime
import com.voria.umsh.app.Destination
import com.voria.umsh.app.FreshHostRule
import com.voria.umsh.app.HostState
import com.voria.umsh.app.LocalAppCoreHost
import com.voria.umsh.app.LocalAppRuntime
import com.voria.umsh.app.ShellState
import com.voria.umsh.app.ShotRule
import com.voria.umsh.app.Tags
import com.voria.umsh.app.TestWindows
import com.voria.umsh.app.UmshKey
import com.voria.umsh.app.UmshShell
import com.voria.umsh.app.rememberShellState
import com.voria.umsh.core.MobileIdentity
import com.voria.umsh.core.MobileKeyTable
import com.voria.umsh.core.UlcpManageCategory
import com.voria.umsh.core.publicIdentityBytes
import com.voria.umsh.designsystem.LocalWindowOverride
import com.voria.umsh.designsystem.UmshTheme
import com.voria.umsh.features.remotemanagement.ManageTarget
import com.voria.umsh.features.remotemanagement.ManagedDeviceLease
import com.voria.umsh.features.remotemanagement.PropertyIds
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test

/**
 * Screenshots of `manage-connectivity.svg` 1–6 for the build report, over
 * the staged air, with each one's accessibility dump beside it. Off unless
 * the run passes `-e shots <suffix>`, the suffix naming the device's
 * appearance.
 */
class ManageConnectivityShots {
    @get:Rule(order = 0) val shots = ShotRule()

    @get:Rule(order = 1) val fresh = FreshHostRule()

    @get:Rule(order = 2) val compose = createAndroidComposeRule<ComponentActivity>()

    private lateinit var shell: ShellState

    private val instrumentation get() = InstrumentationRegistry.getInstrumentation()
    private val context get() = instrumentation.targetContext

    @Before
    fun onlyWhenAsked() = assumeTrue(shots.enabled)

    private fun shot(name: String) = shots.take(name, compose, SETTLE_MS, tree = true)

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
                    LocalWindowOverride provides shots.pinned(TestWindows.Phone),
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

    /** Refresh on a Tallac Ridge page, until it has read. */
    private fun refreshed() {
        click(Tags.MANAGE_REFRESH)
        compose.waitUntil(TIMEOUT) { present(Tags.MANAGE_REFRESH) && !present(Tags.MANAGE_CANCEL) }
    }

    /**
     * Field Office stored and joined, by the probe, so a shot needs no
     * typing. Within [JOIN_TIMEOUT]: the first card over the mesh on a
     * fresh host can take most of [TIMEOUT] by itself.
     */
    private fun joinOffice(probe: ManagedDeviceLease) = runBlocking {
        withTimeout(JOIN_TIMEOUT) {
            probe.loadCard().await()
            probe.refreshCategory(UlcpManageCategory.WIFI).await()
            val wifi = probe.view.value.readings[UlcpManageCategory.WIFI]?.properties
            val stored = wifi?.wifiNetworks.orEmpty()
            val up = wifi?.wifiEnabled == true && wifi.wifiLink?.state?.toInt() == LINK_UP
            if (!up || stored.none { it.ssid.contentEquals(OFFICE) }) {
                if (stored.any { it.ssid.contentEquals(OFFICE) }) probe.forgetNetwork(OFFICE).await()
                val outcome = probe.joinNetwork(OFFICE, OFFICE_SECURITY, false, "fieldwork".toByteArray(), null).await()
                android.util.Log.i(TAG, "Field Office joined: $outcome")
            }
        }
    }

    /** Board 1: Bluetooth, with its pairings. */
    @Test
    fun board1Bluetooth() {
        val runtime = runtime()
        show(runtime, UlcpManageCategory.BLUETOOTH)
        refreshed()
        shot("manage-connectivity-1")
    }

    /**
     * Board 2: Wi-Fi joined to Field Office, with Nearby from a scan; and
     * board 3, Join network from a heard row. Field Office is joined first
     * by the probe, so the shot needs no typing.
     */
    @Test
    fun boards2And3Wifi() {
        val runtime = runtime()
        val probe = probe(runtime)
        joinOffice(probe)
        show(runtime, UlcpManageCategory.WIFI)
        refreshed()
        click(Tags.MANAGE_WIFI_SCAN)
        compose.waitUntil(TIMEOUT) { present(Tags.manageWifiHeard(0)) && present(Tags.MANAGE_WIFI_SCAN) }
        shot("manage-connectivity-2")
        val heard = probe.view.value.record.heardNetworks
        val guest = heard.indexOfFirst { String(it.result.ssid) == "Depot Guest" }.takeIf { it >= 0 } ?: 0
        click(Tags.manageWifiHeard(guest))
        waitFor(Tags.MANAGE_WIFI_DIALOG)
        shot("manage-connectivity-3")
        probe.release()
    }

    /** Board 4: Network, IPv4 by DHCP on Field Office. */
    @Test
    fun board4Network() {
        val runtime = runtime()
        val probe = probe(runtime)
        joinOffice(probe)
        probe.release()
        show(runtime, UlcpManageCategory.NETWORK)
        refreshed()
        shot("manage-connectivity-4")
    }

    /** Board 5: Bridge, with its identity to authorize. */
    @Test
    fun board5Bridge() {
        val runtime = runtime()
        show(runtime, UlcpManageCategory.BRIDGE)
        refreshed()
        // A server identity typed in, not applied, to show it grouped.
        val server = Tags.manageProperty(PropertyIds.all.bridgeServerKey)
        waitFor(server)
        compose.onNodeWithTag(server).performScrollTo()
        compose.onNodeWithTag(server).performTextReplacement(SERVER)
        compose.runOnUiThread {
            val view = compose.activity.window.decorView
            view.findFocus()?.let { focused ->
                compose.activity.getSystemService(InputMethodManager::class.java).hideSoftInputFromWindow(focused.windowToken, 0)
            }
            view.clearFocus()
        }
        shot("manage-connectivity-5")
    }

    /** Board 6: Peer nodes, a saved peer among the peers and this phone among the administrators. */
    @Test
    fun board6PeerNodes() {
        val runtime = runtime()
        val probe = probe(runtime)
        runBlocking {
            // The first card over the mesh on a fresh host can take most of TIMEOUT by itself.
            withTimeout(JOIN_TIMEOUT) {
                probe.loadCard().await()
                probe.refreshCategory(UlcpManageCategory.PEER_NODES).await()
                val saved = runtime.appState.first { it != null }!!.peers.filter { it.isSaved && it.address != TALLAC && !it.isCompanionRadio }
                val keys = saved.take(2).mapNotNull { runCatching { publicIdentityBytes(it.address) }.getOrNull() }
                probe.setKeys(MobileKeyTable.PEERS, keys).await()
            }
        }
        show(runtime, UlcpManageCategory.PEER_NODES)
        refreshed()
        shot("manage-connectivity-6")
        runBlocking { withTimeout(TIMEOUT) { probe.setKeys(MobileKeyTable.PEERS, emptyList()).await() } }
        probe.release()
    }

    /**
     * `node-picker.svg`: the picker from Add administrators, with two nodes
     * picked; a search; a node named by its address; then Peer nodes with a
     * stranger among the peers and this phone missing from them.
     */
    @Test
    fun nodePicker() {
        val runtime = runtime()
        val probe = probe(runtime)
        runBlocking {
            withTimeout(JOIN_TIMEOUT) {
                probe.loadCard().await()
                probe.refreshCategory(UlcpManageCategory.PEER_NODES).await()
                probe.setKeys(MobileKeyTable.PEERS, emptyList()).await()
            }
        }
        show(runtime, UlcpManageCategory.PEER_NODES)
        refreshed()
        shot("node-picker-1")
        click(Tags.managePeerNodesAdd("admins"))
        waitFor(Tags.NODE_PICKER_LIST)
        shot("node-picker-2-open")
        val people = runtime.appState.value!!.peers.filter { it.isSaved && it.offersTextMessages && !it.isCompanionRadio }
        people.take(3).forEach { peer ->
            compose.onNodeWithTag(Tags.NODE_PICKER_LIST).performScrollToNode(hasTestTag(Tags.nodePickerRow(peer.address)))
            compose.onNodeWithTag(Tags.nodePickerRow(peer.address)).performClick()
        }
        shot("node-picker-2")
        compose.onNodeWithTag(Tags.NODE_PICKER_SEARCH).performTextReplacement("ri")
        shot("node-picker-3")
        compose.onNodeWithTag(Tags.NODE_PICKER_SEARCH).performTextReplacement(STRANGER)
        waitFor(Tags.nodePickerRow(STRANGER))
        compose.onNodeWithTag(Tags.nodePickerRow(STRANGER)).performClick()
        shot("node-picker-4")
        compose.onNodeWithTag(Tags.DIALOG_CLOSE).performClick()
        waitFor(Tags.managePeerNodesAdd("peers"))
        runBlocking {
            withTimeout(TIMEOUT) {
                val keys = (people.drop(1).take(2).map { it.address } + STRANGER).map(::publicIdentityBytes)
                probe.setKeys(MobileKeyTable.PEERS, keys).await()
            }
        }
        refreshed()
        compose.onNodeWithTag(Tags.managePeerNodesAdd("peers")).performScrollTo()
        shot("node-picker-1-peers")
        runBlocking { withTimeout(TIMEOUT) { probe.setKeys(MobileKeyTable.PEERS, emptyList()).await() } }
        probe.release()
    }

    private companion object {
        const val TAG = "ManageConnectivityShots"
        const val TIMEOUT = 30_000L
        const val JOIN_TIMEOUT = 60_000L
        const val SETTLE_MS = 1_000L

        /** `wifi_link.state` Up. */
        const val LINK_UP = 2
        val OFFICE = "Field Office".toByteArray()

        /** No staged node is made from this seed. */
        val STRANGER = MobileIdentity.unlock(ByteArray(32) { 0x5d }).use { it.publicIdentity().canonicalAddress }

        /** WPA2, the weakest Field Office offers, which any station takes. */
        const val OFFICE_SECURITY = 2

        /** A server identity to type: any canonical address will do. */
        val SERVER = MobileIdentity.unlock(ByteArray(32) { 0x51 }).use { it.publicIdentity().canonicalAddress }

        val TALLAC = MobileIdentity.unlock(ByteArray(32) { 0x22 }).use { it.publicIdentity().canonicalAddress }
    }
}
