package com.voria.umsh.features.map

import androidx.compose.animation.core.Animatable
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.statusBars
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.ui.platform.LocalContext
import com.voria.umsh.app.UmshApplication
import com.voria.umsh.designsystem.CoordinateText
import com.voria.umsh.designsystem.isTwoPaneLayout
import com.voria.umsh.designsystem.rememberCopier
import com.voria.umsh.models.MapNode
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.derivedStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableDoubleStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.isTraversalGroup
import androidx.compose.ui.semantics.traversalIndex
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.voria.umsh.R
import com.voria.umsh.app.LocalAppCoreHost
import com.voria.umsh.app.LocalAppRuntime
import com.voria.umsh.app.Tags
import com.voria.umsh.app.runtimeViewModel
import com.voria.umsh.designsystem.UmshScaffold
import com.voria.umsh.designsystem.UmshTopAppBar
import com.voria.umsh.designsystem.capabilityLabelRes
import com.voria.umsh.designsystem.rememberListEnvironment
import com.voria.umsh.features.peers.PeerDistance
import com.voria.umsh.models.Capabilities
import java.time.Instant
import kotlin.math.roundToInt

/**
 * The Map tab (`map.svg` 1–7): every node that reported a location over
 * MapLibre, three filter chips, and the list as a sheet with three detents
 * above the navigation bar, or on an expanded window a side sheet beside
 * the rail (board 7). [settled] is the entry's transition having finished,
 * which the map waits for before loading its style. [focus] is a pin Show
 * on map asked for ([com.voria.umsh.app.ShellState.showOnMap]), handed to
 * the map once it can show it and then given back through [onFocusTaken].
 */
@Composable
fun MapScreen(
    settled: Boolean,
    focus: String?,
    onFocusTaken: (String) -> Unit,
    onOpenPeer: (String) -> Unit,
    onDiscover: () -> Unit,
    onShowList: () -> Unit,
) {
    val list = rememberListEnvironment()
    // The format itself, filled per row by MapNaming.
    val repeaterHint = stringResource(R.string.repeater_hint_row)
    val environment = remember(list, repeaterHint) { MapEnvironment(MapNaming(list.names, repeaterHint), list.collation) }
    val preferences = LocalAppCoreHost.current.preferences
    val host = LocalAppCoreHost.current
    val viewModel = runtimeViewModel { MapViewModel(it, environment, preferences.mapFilters, preferences::setMapFilters) }
    LaunchedEffect(environment) { viewModel.setEnvironment(environment) }
    val state by viewModel.state.collectAsStateWithLifecycle()
    val detent by viewModel.detent.collectAsStateWithLifecycle()
    val request by viewModel.request.collectAsStateWithLifecycle()
    val radio by LocalAppRuntime.current.radio.collectAsStateWithLifecycle()
    LaunchedEffect(state) { viewModel.shown(state) }
    DisposableEffect(viewModel) { onDispose(viewModel::hidden) }
    // A radio that confirmed firmware update entry is leaving UMSH: nothing more is asked of it (§3.6).
    val radioInDfu by LocalAppRuntime.current.companionEnteredDfu.collectAsStateWithLifecycle()
    RadioPositionPoll(needed = radio?.provisioning?.supportsGnss == true && !radioInDfu, refresh = { host.refreshRadioPosition() })
    // Taken only once the map has shown it: a page that leaves first leaves it for the next.
    LaunchedEffect(focus) {
        val pin = focus ?: return@LaunchedEffect
        viewModel.focus(pin)
        onFocusTaken(pin)
    }
    val rowActions = rememberRowActions(environment, onOpenPeer)

    if (isTwoPaneLayout()) {
        SideSheetMap(viewModel, state, request, settled, environment, rowActions, onDiscover, onShowList, onOpenPeer)
        return
    }

    UmshScaffold(
        topBar = { UmshTopAppBar(stringResource(R.string.nav_map)) },
        modifier = Modifier.testTag(Tags.MAP_ROOT),
    ) { padding ->
        // TalkBack reads the chips, then the map, then what floats over its foot, then the list (§3.13).
        BoxWithConstraints(Modifier.padding(padding).fillMaxSize().semantics { isTraversalGroup = true }) {
            val density = LocalDensity.current
            val fontScale = LocalConfiguration.current.fontScale
            var chipsHeight by remember { mutableIntStateOf(0) }
            var headerHeight by remember { mutableIntStateOf(0) }
            var rowHeight by remember { mutableIntStateOf(0) }
            val mapHeight = maxHeight
            var attributionHeight by remember { mutableIntStateOf(0) }
            var scaleHeight by remember { mutableIntStateOf(0) }
            // The scale's reading; where the camera last rested until the new view reports.
            var metersPerDp by remember {
                mutableDoubleStateOf(viewModel.camera?.let { MapCamera.metersPerDp(it.zoom, it.center.latitude) } ?: 0.0)
            }
            val row = if (rowHeight > 0) with(density) { rowHeight.toDp() } else ROW_DP * fontScale
            val peek = with(density) { headerHeight.toDp() } + row
            // The sheet stops below the chips and the attribution, which never gives way.
            val ceiling = maxHeight - with(density) { (chipsHeight + attributionHeight).toDp() } - OVERLAY_GAP * 2
            val resting = sheetHeight(detent, maxHeight, peek, ceiling)
            val count = pluralStringResource(R.plurals.map_nodes_count, state.rows.size, state.rows.size)
            // The sheet's live height, read while laying out what floats above it, never while composing.
            val liveSheet = remember { Animatable(with(density) { resting.toPx() }) }
            val gapPx = with(density) { OVERLAY_GAP.roundToPx() }
            // The scale gives way when a tall sheet leaves no room under the chips; the attribution never does.
            val scaleFits by remember(mapHeight, density) {
                derivedStateOf {
                    val room = with(density) { mapHeight.toPx() } - liveSheet.value - chipsHeight - attributionHeight - scaleHeight - gapPx * 3
                    room >= 0 || scaleHeight == 0
                }
            }

            UmshMap(
                scene = state.scene,
                initialCamera = viewModel.camera,
                request = request,
                insets = MapInsets(top = with(density) { chipsHeight.toDp() }, bottom = resting),
                settled = settled,
                description = stringResource(R.string.map_surface, count),
                onCameraIdle = viewModel::cameraIdle,
                onCameraMove = { camera -> metersPerDp = MapCamera.metersPerDp(camera.zoom, camera.center.latitude) },
                onUserMove = viewModel::cameraMovedByUser,
                onRequestDone = viewModel::requestDone,
                onPinClick = viewModel::select,
                onMapClick = viewModel::clearSelection,
                modifier = Modifier.fillMaxSize().semantics { traversalIndex = 1f },
            )
            MapChips(
                filters = state.filters,
                onTier = viewModel::setTier,
                onRecency = viewModel::setRecency,
                onToggleCapability = viewModel::toggleCapability,
                onAnyCapability = viewModel::anyCapability,
                onClearFilters = viewModel::clearFilters,
                modifier = Modifier
                    .align(Alignment.TopStart)
                    .onSizeChanged { chipsHeight = it.height }
                    .semantics { isTraversalGroup = true },
            )
            Column(
                Modifier
                    .align(Alignment.BottomStart)
                    .fillMaxWidth()
                    .offset { IntOffset(0, -(liveSheet.value.roundToInt() + gapPx)) }
                    .semantics {
                        isTraversalGroup = true
                        traversalIndex = 2f
                    },
                verticalArrangement = Arrangement.spacedBy(OVERLAY_GAP),
            ) {
                if (scaleFits) {
                    // Only the chip reads the camera's scale: a pan recomposes nothing else.
                    ScaleChip({ metersPerDp }, Modifier.padding(start = 12.dp).onSizeChanged { scaleHeight = it.height }.testTag(Tags.MAP_SCALE))
                }
                MapAttribution(Modifier.align(Alignment.End).padding(end = 8.dp).onSizeChanged { attributionHeight = it.height })
            }
            MapSheet(
                detent = detent,
                onDetent = viewModel::setDetent,
                available = maxHeight,
                peek = peek,
                ceiling = ceiling,
                height = liveSheet,
                header = { Text(headerText(state), style = MaterialTheme.typography.titleSmall, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                onHeaderHeight = { headerHeight = it },
                modifier = Modifier
                    .align(Alignment.BottomCenter)
                    .semantics {
                        isTraversalGroup = true
                        traversalIndex = 3f
                    },
            ) {
                SheetContent(
                    state = state,
                    onRow = { key -> tapRow(viewModel, state, key, onOpenPeer) },
                    onRowHeight = { if (rowHeight == 0) rowHeight = it },
                    environment = environment,
                    actions = rowActions,
                    onDiscover = onDiscover,
                    onShowList = onShowList,
                    onClearFilters = viewModel::clearFilters,
                    onShowOlder = viewModel::showOlder,
                )
            }
        }
    }
}

/** A row tapped: selects it, or, already selected, opens its page (a node known only by its hint has none). */
private fun tapRow(viewModel: MapViewModel, state: MapUiState, key: String, onOpenPeer: (String) -> Unit) {
    if (key == state.selectedKey) {
        state.rows.firstOrNull { it.key == key }?.peer?.let { onOpenPeer(it.address) }
    } else {
        viewModel.select(key)
    }
}

/** What a row's long press offers (`map.svg` 4), bound to this screen. */
private class RowActions(
    val details: (MapNode) -> (() -> Unit)?,
    val copy: (MapNode) -> Unit,
    /** Null when no app on the phone opens a place: the item is hidden. */
    val openInMaps: ((MapNode) -> Unit)?,
)

@Composable
private fun rememberRowActions(environment: MapEnvironment, onOpenPeer: (String) -> Unit): RowActions {
    val context = LocalContext.current
    val apps = (context.applicationContext as UmshApplication).externalApps
    val copier = rememberCopier()
    // Asked again on every resume: a map app installed while Map stayed composed shows up on return.
    var resumes by remember { mutableIntStateOf(0) }
    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) { resumes++ }
    val opensGeo = remember(apps, resumes) { apps.canOpenGeo(context) }
    val openPeer by rememberUpdatedState(onOpenPeer)
    return remember(environment, copier, opensGeo, apps) {
        RowActions(
            details = { node -> node.peer?.let { peer -> { openPeer(peer.address) } } },
            copy = { node ->
                copier.copy(CoordinateText.pair(node.latitude, node.longitude, node.cellMeters), R.string.coordinates_copied)
            },
            openInMaps = if (opensGeo) {
                { node -> apps.openGeo(context, OpenInMaps.geoUri(node, environment.naming.title(node))) }
            } else {
                null
            },
        )
    }
}

@Composable
private fun SheetContent(
    state: MapUiState,
    onRow: (String) -> Unit,
    onRowHeight: (Int) -> Unit,
    environment: MapEnvironment,
    actions: RowActions,
    onDiscover: () -> Unit,
    onShowList: () -> Unit,
    onClearFilters: () -> Unit,
    onShowOlder: () -> Unit,
) {
    if (state.loading) {
        Box(Modifier.fillMaxSize().testTag(Tags.MAP_LOADING), contentAlignment = Alignment.TopCenter) {
            CircularProgressIndicator(Modifier.padding(top = 16.dp))
        }
        return
    }
    state.empty?.let { empty ->
        MapEmptyState(empty, onDiscover, onShowList, onClearFilters, onShowOlder)
        return
    }
    val listState = rememberLazyListState()
    LaunchedEffect(state.selectedKey) { if (state.selectedKey != null) listState.animateScrollToItem(0) }
    // New filters start the list from the top: the nearest node, not wherever the last list was.
    LaunchedEffect(state.filters) { listState.scrollToItem(0) }
    val now = Instant.ofEpochMilli(state.nowMs)
    val locale = LocalConfiguration.current.locales[0]
    val origin = state.radioFix?.let { LatLon(it.latitude, it.longitude) }
    LazyColumn(state = listState, modifier = Modifier.fillMaxSize().testTag(Tags.MAP_LIST)) {
        itemsIndexed(state.rows, key = { _, node -> node.key }) { index, node ->
            MapNodeRow(
                node = node,
                title = environment.naming.title(node),
                subtitle = mapSubtitleText(node, environment.naming.names, now),
                distance = origin?.let { PeerDistance.text(MapNodes.distanceMeters(it, node), locale) },
                selected = node.key == state.selectedKey,
                onClick = { onRow(node.key) },
                onDetails = actions.details(node),
                onCopyCoordinates = { actions.copy(node) },
                onOpenInMaps = actions.openInMaps?.let { open -> { open(node) } },
                modifier = if (index == 0) Modifier.onSizeChanged { onRowHeight(it.height) } else Modifier,
            )
        }
    }
}

/** No rows (`map.svg` 5–6): why, and the way out. */
@Composable
private fun MapEmptyState(
    empty: MapEmpty,
    onDiscover: () -> Unit,
    onShowList: () -> Unit,
    onClearFilters: () -> Unit,
    onShowOlder: () -> Unit,
) {
    Column(
        // Scrolls: a half sheet on a small phone is shorter than the words and the buttons.
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 32.dp, vertical = 24.dp).testTag(Tags.MAP_EMPTY),
        verticalArrangement = Arrangement.spacedBy(16.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        val title = when (empty) {
            MapEmpty.NoLocations -> R.string.map_empty_no_locations
            MapEmpty.NoMatch -> R.string.map_empty_no_match
            MapEmpty.NoRecent -> R.string.map_empty_no_recent
        }
        Text(
            stringResource(title),
            style = MaterialTheme.typography.titleMedium,
            textAlign = TextAlign.Center,
            modifier = Modifier.semantics {
                heading()
                liveRegion = LiveRegionMode.Polite
            },
        )
        when (empty) {
            MapEmpty.NoLocations -> {
                Button(onClick = onDiscover, modifier = Modifier.testTag(Tags.MAP_EMPTY_DISCOVER)) { Text(stringResource(R.string.discover_peers)) }
                TextButton(onClick = onShowList, modifier = Modifier.testTag(Tags.MAP_EMPTY_SHOW_LIST)) { Text(stringResource(R.string.map_show_list)) }
            }
            MapEmpty.NoMatch ->
                Button(onClick = onClearFilters, modifier = Modifier.testTag(Tags.MAP_EMPTY_CLEAR)) { Text(stringResource(R.string.map_clear_filters)) }
            MapEmpty.NoRecent ->
                Button(onClick = onShowOlder, modifier = Modifier.testTag(Tags.MAP_EMPTY_SHOW_OLDER)) { Text(stringResource(R.string.map_show_older)) }
        }
    }
}

/**
 * The map on an expanded window (`map.svg` 7): the list as a side sheet
 * in the list pane's place beside the rail, with the title and the count
 * above it, and the map, its chips and its foot in the rest. The map is
 * its own area, so a node is centered in what is visible of it with no
 * padding for the list.
 */
@Composable
private fun SideSheetMap(
    viewModel: MapViewModel,
    state: MapUiState,
    request: CameraRequest?,
    settled: Boolean,
    environment: MapEnvironment,
    actions: RowActions,
    onDiscover: () -> Unit,
    onShowList: () -> Unit,
    onOpenPeer: (String) -> Unit,
) {
    val density = LocalDensity.current
    var chipsHeight by remember { mutableIntStateOf(0) }
    var metersPerDp by remember {
        mutableDoubleStateOf(viewModel.camera?.let { MapCamera.metersPerDp(it.zoom, it.center.latitude) } ?: 0.0)
    }
    val count = pluralStringResource(R.plurals.map_nodes_count, state.rows.size, state.rows.size)
    Row(Modifier.fillMaxSize().testTag(Tags.MAP_ROOT).semantics { isTraversalGroup = true }) {
        Box(
            Modifier
                .width(SIDE_SHEET_WIDTH)
                .fillMaxHeight()
                .testTag(Tags.MAP_SIDE_SHEET)
                .semantics { isTraversalGroup = true },
        ) {
            UmshScaffold(topBar = { UmshTopAppBar(stringResource(R.string.nav_map)) }) { padding ->
                Column(Modifier.padding(padding).fillMaxSize()) {
                    Text(
                        headerText(state),
                        style = MaterialTheme.typography.titleSmall,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp).testTag(Tags.MAP_SHEET_HEADER),
                    )
                    SheetContent(
                        state = state,
                        onRow = { key -> tapRow(viewModel, state, key, onOpenPeer) },
                        onRowHeight = {},
                        environment = environment,
                        actions = actions,
                        onDiscover = onDiscover,
                        onShowList = onShowList,
                        onClearFilters = viewModel::clearFilters,
                        onShowOlder = viewModel::showOlder,
                    )
                }
            }
        }
        Box(
            Modifier
                .weight(1f)
                .fillMaxHeight()
                .semantics { isTraversalGroup = true },
        ) {
            UmshMap(
                scene = state.scene,
                initialCamera = viewModel.camera,
                request = request,
                insets = MapInsets(top = with(density) { chipsHeight.toDp() }),
                settled = settled,
                description = stringResource(R.string.map_surface, count),
                onCameraIdle = viewModel::cameraIdle,
                onCameraMove = { camera -> metersPerDp = MapCamera.metersPerDp(camera.zoom, camera.center.latitude) },
                onUserMove = viewModel::cameraMovedByUser,
                onRequestDone = viewModel::requestDone,
                onPinClick = viewModel::select,
                onMapClick = viewModel::clearSelection,
                modifier = Modifier.fillMaxSize().semantics { traversalIndex = 1f },
            )
            MapChips(
                filters = state.filters,
                onTier = viewModel::setTier,
                onRecency = viewModel::setRecency,
                onToggleCapability = viewModel::toggleCapability,
                onAnyCapability = viewModel::anyCapability,
                onClearFilters = viewModel::clearFilters,
                modifier = Modifier
                    .align(Alignment.TopStart)
                    .onSizeChanged { chipsHeight = it.height }
                    .windowInsetsPadding(WindowInsets.statusBars)
                    .semantics { isTraversalGroup = true },
            )
            Column(
                Modifier
                    .align(Alignment.BottomStart)
                    .fillMaxWidth()
                    .navigationBarsPadding()
                    .padding(bottom = OVERLAY_GAP)
                    .semantics {
                        isTraversalGroup = true
                        traversalIndex = 2f
                    },
                verticalArrangement = Arrangement.spacedBy(OVERLAY_GAP),
            ) {
                ScaleChip({ metersPerDp }, Modifier.padding(start = 12.dp).testTag(Tags.MAP_SCALE))
                MapAttribution(Modifier.align(Alignment.End).padding(end = 8.dp))
            }
        }
    }
}

/**
 * The sheet's header (`map.svg` 1, 3, 6): the count, then each filter that
 * differs from the defaults ("2 nodes · Repeater", "0 nodes · Favorites ·
 * Past hour").
 */
@Composable
private fun headerText(state: MapUiState): String {
    val filters = state.filters
    val chosen = Capabilities.NAMED.filter { filters.capabilities and it != 0 }
    val parts = buildList {
        add(pluralStringResource(R.plurals.map_nodes_count, state.rows.size, state.rows.size))
        if (filters.tier != MapTier.All) add(stringResource(filters.tier.label))
        when (chosen.size) {
            0 -> Unit
            1 -> add(stringResource(capabilityLabelRes(chosen.single())!!))
            else -> add(pluralStringResource(R.plurals.map_capabilities_count, chosen.size, chosen.size))
        }
        if (filters.recency != MapRecency.STANDARD) add(stringResource(filters.recency.label))
    }
    val join = stringResource(R.string.map_header_join)
    return parts.reduce { text, part -> join.format(text, part) }
}

/** A list row before one is measured: a two-line list item. */
private val ROW_DP: Dp = 72.dp

/** The side sheet's width on an expanded window (`map.svg` 7): a list pane's. */
private val SIDE_SHEET_WIDTH: Dp = 360.dp

/** The space between the sheet, the scale, the attribution and the chips. */
private val OVERLAY_GAP: Dp = 4.dp
