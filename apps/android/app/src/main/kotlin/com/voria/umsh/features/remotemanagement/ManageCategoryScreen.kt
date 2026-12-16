package com.voria.umsh.features.remotemanagement

import androidx.activity.compose.LocalActivity
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.voria.umsh.R
import com.voria.umsh.app.LocalAppCoreHost
import com.voria.umsh.app.LocalRegionService
import com.voria.umsh.app.NodePickerUse
import com.voria.umsh.app.PendingResult
import com.voria.umsh.app.Tags
import com.voria.umsh.app.runtimeViewModel
import com.voria.umsh.core.MobileDraftKind
import com.voria.umsh.core.MobileDraftReviewRecord
import com.voria.umsh.core.MobileManagementDraft
import com.voria.umsh.core.UlcpManageCategory
import com.voria.umsh.designsystem.ValueRow
import com.voria.umsh.services.format.PhoneZone
import com.voria.umsh.services.location.LocationGrant
import com.voria.umsh.services.location.rememberLocationAskers
import com.voria.umsh.services.regions.RegionState
import com.voria.umsh.features.peers.nodepicker.NodePickerRequest
import com.voria.umsh.features.regions.RegionRequest
import java.time.Instant
import kotlinx.coroutines.delay

/**
 * One category of a managed device (`manage-device.svg` 3–8), pushed on
 * the stack of the Manage device page that opened it. Read on opening
 * (from the cache over the mesh), asked again on Refresh; a category with
 * settings turns Refresh into Apply once edited.
 */
@Composable
fun ManageCategoryScreen(
    target: ManageTarget,
    category: UlcpManageCategory,
    onBack: () -> Unit,
    links: CategoryLinks = CategoryLinks.None,
    meshCore: Boolean = false,
) {
    val viewModel = runtimeViewModel {
        ManageCategoryViewModel(it, target, category, if (meshCore) MobileDraftKind.MESH_CORE else CategoryTable.draftKind(category))
    }
    val state by viewModel.state.collectAsStateWithLifecycle()
    val view by viewModel.view.collectAsStateWithLifecycle()
    val peer by viewModel.peer.collectAsStateWithLifecycle()
    val radio by viewModel.radio.collectAsStateWithLifecycle()
    val now by viewModel.now.collectAsStateWithLifecycle()
    val draft by viewModel.draft.collectAsStateWithLifecycle()
    val review by viewModel.review.collectAsStateWithLifecycle()
    val leaving by viewModel.leaving.collectAsStateWithLifecycle()
    val readingPhone by viewModel.readingPhone.collectAsStateWithLifecycle()
    val phoneProblem by viewModel.phoneProblem.collectAsStateWithLifecycle()
    LaunchedEffect(viewModel) { viewModel.shown() }
    // A place or zone handed back from above: taken once the draft exists to
    // take it (after process death, once the reading is back), so it is
    // never dropped on a page still opening; nodes chosen, once the list
    // they join is read. The core queues the change behind whatever else is
    // asked and makes it to the list as it is then, so it need not wait.
    val result = links.result
    val takes = if (result is PendingResult.Nodes) view?.keys(result.use.keyTable) != null else draft != null
    LaunchedEffect(result, takes) {
        if (result == null || !takes) return@LaunchedEffect
        when (result) {
            is PendingResult.Place -> viewModel.place(result.latitude, result.longitude, result.precision)
            is PendingResult.Zone -> viewModel.chooseZone(result.rule)
            is PendingResult.Regions -> viewModel.adoptRegions(result.outcome)
            is PendingResult.Nodes -> viewModel.addNodes(result.use.keyTable, result.addresses)
            is PendingResult.Scan -> Unit
        }
        links.takeResult()
    }

    // Update based on location, once Identity and GNSS are in.
    val regionRequest by viewModel.regionRequest.collectAsStateWithLifecycle()
    LaunchedEffect(regionRequest) {
        regionRequest?.let {
            links.openRegionSuggestion(it)
            viewModel.regionRequestShown()
        }
    }
    // A listed node this phone had no record of, now that it has one.
    val nodeToOpen by viewModel.nodeToOpen.collectAsStateWithLifecycle()
    LaunchedEffect(nodeToOpen) {
        nodeToOpen?.let {
            links.openPeer(it)
            viewModel.nodeOpened()
        }
    }
    val activity = LocalActivity.current
    DisposableEffect(viewModel) {
        onDispose { if (activity?.isChangingConfigurations != true) viewModel.pageHidden() }
    }

    val title = if (meshCore) stringResource(R.string.manage_meshcore_title) else CategoryTable.entry(category)?.let { stringResource(it.title) } ?: ""
    val shown = view
    if (shown == null) {
        ManagementOpening(state, title, onBack, Tags.MANAGE_CATEGORY)
        return
    }
    val editing = if (meshCore || CategoryTable.draftKind(category) != null) {
        Editing(
            hasEdits = review?.hasEdits == true,
            hasProblems = review?.problems?.isNotEmpty() == true,
            warning = EditorText.warning(review?.warning, shown.record.link),
            apply = { leaveAfter -> viewModel.apply(leaveAfter) },
            discard = viewModel::discard,
            leaving = leaving,
            left = viewModel::left,
        )
    } else {
        null
    }
    ManagementScaffold(
        title = title,
        subtitle = deviceName(shown, peer, radio),
        onBack = onBack,
        view = shown,
        onRefresh = if (shown.enteredDfu) null else viewModel::refresh,
        onCancel = viewModel::cancel,
        onDismissProblem = viewModel::dismissProblem,
        tag = Tags.MANAGE_CATEGORY,
        editing = editing,
    ) { padding ->
        Box(Modifier.padding(padding).fillMaxWidth(), contentAlignment = Alignment.TopCenter) {
            Column(Modifier.widthIn(max = 600.dp).fillMaxWidth().verticalScroll(rememberScrollState()).padding(bottom = 24.dp)) {
                val page = CategoryPage(shown, shown.readings[category], now, draft, review)
                when (category) {
                    UlcpManageCategory.POWER -> PowerContent(page)
                    UlcpManageCategory.SENSORS -> SensorsContent(page)
                    UlcpManageCategory.STATISTICS -> StatisticsContent(page, onReset = viewModel::resetCounters)
                    UlcpManageCategory.GNSS -> GnssContent(page, onEdit = viewModel::edit)
                    UlcpManageCategory.RADIO -> RadioContent(page, onEdit = viewModel::edit)
                    UlcpManageCategory.IDENTITY -> IdentityContent(
                        page,
                        identityActions(viewModel, links, readingPhone, phoneProblem),
                        onEdit = viewModel::edit,
                    )
                    UlcpManageCategory.TIME -> TimeContent(
                        page,
                        phoneRule = remember { PhoneZone.rule() },
                        onSetClock = viewModel::setClockNow,
                        onOpenZones = links.openTimeZones,
                        onEdit = viewModel::edit,
                    )
                    UlcpManageCategory.BLUETOOTH -> BluetoothContent(page, onClear = viewModel::clearBluetoothPairings, onEdit = viewModel::edit)
                    UlcpManageCategory.WIFI -> WifiContent(page, wifiActions(viewModel, links), onEdit = viewModel::edit)
                    UlcpManageCategory.NETWORK -> NetworkContent(page, onEdit = viewModel::edit)
                    UlcpManageCategory.BRIDGE -> BridgeContent(page, onEdit = viewModel::edit)
                    UlcpManageCategory.PEER_NODES -> PeerNodesContent(
                        page,
                        peers = viewModel.knownPeers.collectAsStateWithLifecycle().value,
                        phone = viewModel.phone.collectAsStateWithLifecycle().value,
                        joining = viewModel.joining.collectAsStateWithLifecycle().value,
                        actions = peerNodesActions(viewModel, links),
                    )
                    UlcpManageCategory.LIMITS -> LimitsContent(page, onSetPin = viewModel::setLimitsPin, onEdit = viewModel::edit)
                    UlcpManageCategory.REPEATER -> if (meshCore) {
                        MeshCoreContent(page, onEdit = viewModel::edit)
                    } else {
                        RepeaterContent(page, repeaterActions(viewModel, links), onEdit = viewModel::edit)
                    }
                }
            }
        }
    }
}

/**
 * What a category page reaches above it (§2.3): the place picker and the
 * time zone list, and what they hand back ([result], taken once with
 * [takeResult]); Wi-Fi's network dialogs; and, from Peer nodes, a node's
 * page on the stack the page is on, and the node picker above it.
 */
class CategoryLinks(
    val result: PendingResult?,
    val takeResult: () -> Unit,
    val choosePlace: (latitude: Double?, longitude: Double?, precision: Int?) -> Unit,
    val openTimeZones: (rule: String) -> Unit,
    val openWifiNetwork: (ssid: ByteArray, kind: WifiDialogKind, offered: Int?) -> Unit = { _, _, _ -> },
    val openPeer: (address: String) -> Unit = {},
    val openMeshCore: () -> Unit = {},
    val openRegionSuggestion: (RegionRequest) -> Unit = {},
    val openNodePicker: (NodePickerUse, NodePickerRequest) -> Unit = { _, _ -> },
) {
    companion object {
        val None = CategoryLinks(null, {}, { _, _, _ -> }, {})
    }
}

/**
 * Repeater's reach: Update based on location once the region database is
 * open (it opens with the page), and the MeshCore page.
 */
@Composable
private fun repeaterActions(viewModel: ManageCategoryViewModel, links: CategoryLinks): RepeaterActions {
    val regions = LocalRegionService.current
    LaunchedEffect(regions) { regions.load() }
    val state by regions.state.collectAsStateWithLifecycle()
    val finding by viewModel.findingPlaces.collectAsStateWithLifecycle()
    return RepeaterActions(
        onUpdate = if (state is RegionState.Ready) viewModel::findPlaces else null,
        updating = finding,
        onOpenMeshCore = links.openMeshCore,
    )
}

/** Peer nodes' actions: the ones the device takes at once, and the node picker above the page. */
private fun peerNodesActions(viewModel: ManageCategoryViewModel, links: CategoryLinks) = PeerNodesActions(
    onAddPhone = viewModel::addThisPhone,
    onRemove = viewModel::removeKey,
    onAdd = { use -> viewModel.nodePickerRequest(use)?.let { links.openNodePicker(use, it) } },
    onOpen = viewModel::openNode,
    onLookUp = viewModel::lookUpNode,
)

/** Wi-Fi's actions: the ones the device takes at once, and the network dialogs above the page. */
private fun wifiActions(viewModel: ManageCategoryViewModel, links: CategoryLinks) = WifiActions(
    onScan = viewModel::scanNetworks,
    onJoinKnown = viewModel::joinKnownNetwork,
    onDisconnect = viewModel::disconnectNetwork,
    onAutoJoin = viewModel::setAutoJoin,
    onForget = viewModel::forgetNetwork,
    onOpenNetwork = links.openWifiNetwork,
)

/**
 * Identity's position actions: Use this phone's position asks for precise
 * location first when none is allowed, and with approximate only writes
 * nothing and shows the Allow line (P4-D16).
 */
@Composable
private fun identityActions(
    viewModel: ManageCategoryViewModel,
    links: CategoryLinks,
    readingPhone: Boolean,
    phoneProblem: PhoneProblem?,
): IdentityActions {
    val host = LocalAppCoreHost.current
    val askers = rememberLocationAskers(host.preferences, { viewModel.locationGrant.value }) {
        viewModel.locationAnswered()
        when (viewModel.locationGrant.value) {
            LocationGrant.Precise -> viewModel.placeFromPhone()
            LocationGrant.Approximate -> viewModel.needsPrecise()
            LocationGrant.None -> Unit
        }
    }
    return IdentityActions(
        onChooseOnMap = { latitude, longitude, precision -> links.choosePlace(latitude, longitude, precision) },
        onUsePhone = {
            viewModel.locationAnswered()
            when (viewModel.locationGrant.value) {
                LocationGrant.Precise -> viewModel.placeFromPhone()
                LocationGrant.Approximate -> viewModel.needsPrecise()
                LocationGrant.None -> askers.precise.ask()
            }
        },
        onAllowPrecise = { askers.precise.ask() },
        onAnnounce = viewModel::announce,
        readingPhone = readingPhone,
        phoneProblem = phoneProblem,
    )
}

/** What a category's content draws from. */
class CategoryPage(
    val view: ManagedView,
    val reading: CategoryReading?,
    val now: Instant,
    val draft: MobileManagementDraft?,
    val review: MobileDraftReviewRecord?,
) {
    val busy: Boolean get() = view.busy
}

/** The page's one freshness line, under its first reading section. */
@Composable
internal fun ColumnScope.Freshness(page: CategoryPage) = FreshnessLine(page.reading, page.busy, page.now)

/**
 * A read-only row: its value, or why it has none. A [machine] value (an IP
 * or MAC address) is in the monospace. A value with a unit's symbol is read
 * as [spoken].
 */
@Composable
internal fun ReadingRow(label: String, value: String, tag: String? = null, machine: Boolean = false, spoken: String? = null) {
    if (!machine) {
        ValueRow(label, value, tag = tag, spoken = spoken)
        return
    }
    ValueRow(label, tag = tag) {
        Text(
            value,
            style = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

/** A row for a section that has nothing to show yet: "Not read". */
@Composable
internal fun EmptyReading() {
    Text(
        stringResource(R.string.manage_value_not_read),
        style = MaterialTheme.typography.bodyMedium,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp).testTag(Tags.MANAGE_EMPTY_READING),
    )
}

/**
 * The wall clock, a second at a time, while a row that counts (uptime) is
 * on screen: it advances exactly a second per second, so extrapolating
 * from the read is as true as the read was.
 */
@Composable
internal fun tickingMillis(): Long {
    val now by produceState(System.currentTimeMillis()) {
        while (true) {
            delay(TICK_MS)
            value = System.currentTimeMillis()
        }
    }
    return now
}

private const val TICK_MS = 1_000L
