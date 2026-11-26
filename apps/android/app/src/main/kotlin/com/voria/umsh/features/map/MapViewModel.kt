package com.voria.umsh.features.map

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.voria.umsh.app.AppRuntime
import com.voria.umsh.models.MapNode
import com.voria.umsh.services.format.Collation
import com.voria.umsh.services.mobilecore.AppLog
import com.voria.umsh.services.preferences.StoredMapFilters
import com.voria.umsh.services.radio.RadioFix
import kotlin.coroutines.cancellation.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

/** How much of the list sheet shows (`map.svg` 1: peek, half and tall). */
enum class SheetDetent { Peek, Half, Tall }

/** Why the list is empty, for its words and its way out (`map.svg` 5–6). */
enum class MapEmpty { NoLocations, NoMatch, NoRecent }

/** What the map's rows are called and how they sort: words from resources, the collation from the locale. */
data class MapEnvironment(val naming: MapNaming, val collation: Collation)

/** Everything the Map tab draws, from one state answer. */
data class MapUiState(
    /** The store is not read yet. */
    val loading: Boolean = true,
    val filters: MapFilters = MapFilters.DEFAULT,
    /** The nodes the filters admit, nearest first, the selected one on top. */
    val rows: List<MapNode> = emptyList(),
    /** Any node at all reported a location, filters aside: an empty mesh is not an empty filter. */
    val anyLocations: Boolean = false,
    val selectedKey: String? = null,
    /** The companion radio's fix, which rows measure from and This radio marks. */
    val radioFix: RadioFix? = null,
    val nowMs: Long = 0,
    val scene: MapScene = MapScene.EMPTY,
) {
    val empty: MapEmpty?
        get() = when {
            loading || rows.isNotEmpty() -> null
            !anyLocations -> MapEmpty.NoLocations
            filters.isFiltered -> MapEmpty.NoMatch
            else -> MapEmpty.NoRecent
        }
}

/**
 * The Map tab (`map.svg` 1–3, 5–6; iOS `NodeMapView`): the core's pins
 * filtered, ordered and drawn; the selection; the sheet's detent; and the
 * camera, which frames the nodes once and then belongs to the user. Lives
 * in the Map root's entry store, so all of it outlives a tab switch while
 * the map view itself does not. Holds no MapLibre object.
 */
class MapViewModel(
    private val runtime: AppRuntime,
    environment: MapEnvironment,
    savedFilters: Flow<StoredMapFilters>,
    private val saveFilters: suspend (StoredMapFilters) -> Unit,
) : ViewModel() {
    private val environment = MutableStateFlow(environment)

    /** Null until the stored filters are read: nothing is drawn under the wrong ones meanwhile. */
    private val _filters = MutableStateFlow<MapFilters?>(null)
    private val _selected = MutableStateFlow<String?>(null)
    private val _detent = MutableStateFlow(SheetDetent.Peek)
    private val _request = MutableStateFlow<CameraRequest?>(null)
    private var requests = 0L

    /** Where the camera rests; a new map view opens here. */
    var camera: CameraSnapshot? = null
        private set

    /** The camera framed the nodes; from now on it is the user's. */
    private var framed = false

    /** The list was empty when last shown: the sheet was lifted then, and the user's height since is theirs. */
    private var wasEmpty = false

    val detent: StateFlow<SheetDetent> = _detent.asStateFlow()

    /** A camera move for the map to make once; cleared when made. */
    val request: StateFlow<CameraRequest?> = _request.asStateFlow()

    init {
        viewModelScope.launch {
            try {
                val stored = savedFilters.first()
                _filters.compareAndSet(
                    null,
                    MapFilters(MapTier.stored(stored.tier), stored.capabilities, MapRecency.stored(stored.recency)),
                )
            } catch (error: CancellationException) {
                throw error
            } catch (error: Exception) {
                AppLog.w(TAG, "filters unread: ${error.javaClass.simpleName}")
                _filters.compareAndSet(null, MapFilters.DEFAULT)
            }
        }
    }

    private val inputs = combine(runtime.mapNodes, runtime.radio, _filters, runtime.now) { nodes, radio, filters, now ->
        Inputs(nodes, radio?.position, filters, now.toEpochMilli())
    }

    val state: StateFlow<MapUiState> = combine(inputs, _selected, this.environment) { inputs, selected, env ->
        state(inputs, selected, env)
    }.flowOn(Dispatchers.Default).stateIn(viewModelScope, SharingStarted.WhileSubscribed(STOP_TIMEOUT_MS), MapUiState())

    private data class Inputs(val nodes: List<MapNode>?, val fix: RadioFix?, val filters: MapFilters?, val nowMs: Long)

    private fun state(inputs: Inputs, selected: String?, env: MapEnvironment): MapUiState {
        val nodes = inputs.nodes
        val filters = inputs.filters
        if (nodes == null || filters == null) return MapUiState(loading = true, filters = filters ?: MapFilters.DEFAULT)
        val shown = nodes.filter { filters.passes(it, inputs.nowMs) }
        val origin = inputs.fix?.let { LatLon(it.latitude, it.longitude) }
        val ordered = MapNodes.ordered(shown, origin, env.naming, env.collation)
        // The selected row moves to the top (`map.svg` 2).
        val rows = ordered.firstOrNull { it.key == selected }?.let { listOf(it) + (ordered - it) } ?: ordered
        return MapUiState(
            loading = false,
            filters = filters,
            rows = rows,
            anyLocations = nodes.isNotEmpty(),
            selectedKey = selected,
            radioFix = inputs.fix,
            nowMs = inputs.nowMs,
            scene = MapScene.of(shown, selected, inputs.fix),
        )
    }

    fun setEnvironment(environment: MapEnvironment) {
        this.environment.value = environment
    }

    // region Filters

    fun setTier(tier: MapTier) = editFilters { it.copy(tier = tier) }

    fun setRecency(recency: MapRecency) = editFilters { it.copy(recency = recency) }

    fun toggleCapability(capability: Int) = editFilters { it.toggling(capability) }

    /** "Any capability": no capability filter. */
    fun anyCapability() = editFilters { it.copy(capabilities = 0) }

    fun clearFilters() = editFilters { MapFilters.DEFAULT }

    /** "Show older" (`map.svg` 6 note): nodes heard at any time. */
    fun showOlder() = setRecency(MapRecency.AnyTime)

    private fun editFilters(edit: (MapFilters) -> MapFilters) {
        val current = _filters.value ?: MapFilters.DEFAULT
        val next = edit(current)
        if (next == current) return
        _filters.value = next
        viewModelScope.launch {
            try {
                saveFilters(StoredMapFilters(next.tier.stored, next.capabilities, next.recency.stored))
            } catch (error: CancellationException) {
                throw error
            } catch (error: Exception) {
                // Applied for now; the next launch opens on the old ones.
                AppLog.w(TAG, "filters not kept: ${error.javaClass.simpleName}")
            }
        }
    }

    // endregion

    // region Selection and the sheet

    /**
     * A pin or a row tapped: selects the node, flies to it above the sheet,
     * and drops a tall sheet to half (`map.svg` 2).
     */
    fun select(key: String) {
        val node = state.value.rows.firstOrNull { it.key == key } ?: return
        _selected.value = key
        if (_detent.value == SheetDetent.Tall) _detent.value = SheetDetent.Half
        framed = true
        request(CameraRequest.Focus(LatLon(node.latitude, node.longitude), MapCamera.focusSpanMeters(node.cellMeters), nextId()))
    }

    /**
     * Show on map (`peer-page.svg`'s card, a neighbor's menu): once the
     * nodes and the filters are read, selects the node [pin] names and
     * flies to it, widening each filter that hides it only as far as it
     * must (iOS `reveal`). Taken as the reader's own choice, so the first
     * framing never comes after it. Nothing when no pin is drawn for it.
     */
    suspend fun focus(pin: String) {
        val nodes = runtime.mapNodes.first { it != null }.orEmpty()
        val filters = _filters.first { it != null } ?: MapFilters.DEFAULT
        val node = MapNodes.find(nodes, pin) ?: return
        editFilters { filters.revealing(node, runtime.now.value.toEpochMilli()) }
        _selected.value = node.key
        if (_detent.value == SheetDetent.Tall) _detent.value = SheetDetent.Half
        framed = true
        request(CameraRequest.Focus(LatLon(node.latitude, node.longitude), MapCamera.focusSpanMeters(node.cellMeters), nextId()))
    }

    /** A tap on the map away from every pin. */
    fun clearSelection() {
        _selected.value = null
    }

    fun setDetent(detent: SheetDetent) {
        _detent.value = detent
    }

    /**
     * What the shown state asks of the sheet and the camera: the first
     * framing once there is a node to frame (a frame around the radio
     * alone is provisional and does not latch), and an empty list lifted
     * far enough to show why when it appears or turns empty, not on every
     * answer after (iOS `revealEmptyStateIfNeeded`).
     */
    fun shown(state: MapUiState) {
        if (state.loading) return
        val empty = state.empty != null
        if (empty && !wasEmpty && _detent.value == SheetDetent.Peek) _detent.value = SheetDetent.Half
        wasEmpty = empty
        if (framed) return
        val points = state.rows.map { LatLon(it.latitude, it.longitude) } +
            listOfNotNull(state.radioFix?.let { LatLon(it.latitude, it.longitude) })
        val region = MapCamera.fitting(points) ?: return
        if (state.rows.isNotEmpty()) {
            framed = true
        } else if (camera != null) {
            // The radio alone, and the camera has somewhere to be already.
            return
        }
        request(CameraRequest.Fit(region, nextId()))
    }

    /** The screen left: showing it again is an appearance, which lifts an empty list once more. */
    fun hidden() {
        wasEmpty = false
    }

    // endregion

    // region Camera

    fun cameraIdle(snapshot: CameraSnapshot) {
        camera = snapshot
    }

    /** The user moved the map: the framing is theirs from now on. */
    fun cameraMovedByUser() {
        framed = true
    }

    fun requestDone(id: Long) {
        if (_request.value?.id == id) _request.value = null
    }

    private fun request(request: CameraRequest) {
        _request.value = request
    }

    private fun nextId(): Long = ++requests

    // endregion

    private companion object {
        const val TAG = "umsh.map"
        const val STOP_TIMEOUT_MS = 5_000L
    }
}
