package com.voria.umsh.features.peers.nodepicker

import androidx.compose.runtime.saveable.Saver
import androidx.compose.runtime.saveable.listSaver
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.voria.umsh.designsystem.ListEnvironment
import com.voria.umsh.features.peers.PeerFilter
import com.voria.umsh.features.peers.PeerSort
import com.voria.umsh.models.AppStateSnapshot
import com.voria.umsh.models.PeerSummary
import com.voria.umsh.services.mobilecore.AppLog
import kotlin.coroutines.cancellation.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * What a list that takes nodes tells the picker about itself. The picker
 * knows nothing else of it.
 */
data class NodePickerRequest(
    /** Addresses the list already holds, shown as added. */
    val chosen: Set<String> = emptySet(),
    /** Addresses never offered, such as the node the list belongs to. */
    val excluded: Set<String> = emptySet(),
    /** The most nodes the list can hold, [chosen] included; null for no limit. */
    val limit: Int? = null,
    /** The filter to open on, unless it would show nothing. */
    val startingFilter: PeerFilter? = null,
)

/** What was done in a picker, for its page's saved state. */
data class NodePickerChoice(
    val query: String,
    val filter: PeerFilter?,
    /** The nodes chosen, by address, first chosen first. */
    val picks: List<String>,
) {
    companion object {
        /** Null before the picker has opened. */
        val StateSaver: Saver<NodePickerChoice?, Any> = listSaver(
            save = { choice -> choice?.let { listOf(it.query, it.filter?.name.orEmpty()) + it.picks }.orEmpty() },
            restore = { saved ->
                saved.takeIf { it.size >= 2 }?.let { parts ->
                    NodePickerChoice(parts[0], PeerFilter.entries.firstOrNull { it.name == parts[1] }, parts.drop(2))
                }
            },
        )
    }
}

/**
 * Choosing nodes for some list ([NodePickerRequest]): the saved ones, the
 * rest by search, and a node this phone has never heard of by its address
 * or code. The nodes chosen are kept in the order they were chosen;
 * choosing one saves nothing on this phone. [restored] is the [choice] of
 * the picker this one stands in for, after process death.
 */
class NodePickerViewModel(
    appState: Flow<AppStateSnapshot?>,
    val request: NodePickerRequest,
    environment: ListEnvironment,
    savedSort: Flow<String?>,
    private val saveSort: suspend (String) -> Unit,
    restored: NodePickerChoice? = null,
) : ViewModel() {
    private val environment = MutableStateFlow(environment)

    /** The filter on, in one value with whether the picker has opened. */
    private class Opened(val filter: PeerFilter?)

    private val _query = MutableStateFlow(restored?.query.orEmpty())

    /** Null until the peers are read and the filter to open on is chosen; nothing is listed before. */
    private val opened = MutableStateFlow<Opened?>(null)
    private val _picks = MutableStateFlow<List<PeerSummary>>(emptyList())

    private val peers: Flow<List<PeerSummary>> = appState.filterNotNull().map { it.peers }.distinctUntilChanged()
    private val storedSort: Flow<PeerSort> = savedSort.map { name -> PeerSort.named(name).takeIf { it in NodePickerArrangement.SORTS } ?: PeerSort.Alphabetical }

    val query: StateFlow<String> = _query.asStateFlow()
    val filter: StateFlow<PeerFilter?> = opened.map { it?.filter }.stateIn(viewModelScope, SharingStarted.Eagerly, null)
    val sort: StateFlow<PeerSort> = storedSort.stateIn(viewModelScope, SharingStarted.Eagerly, PeerSort.Alphabetical)

    /** The nodes chosen, first chosen first, as the store knows them now. */
    val picks: StateFlow<List<PeerSummary>> = _picks.asStateFlow()

    // The stored order itself, not [sort]'s default: the list waits for it rather than redrawing in another order.
    private val arrangement = combine(_query, opened.filterNotNull(), storedSort) { query, opened, sort ->
        NodePickerArrangement(query.trim(), opened.filter, sort)
    }

    /** What to save of the page; null until it has opened. */
    val choice: StateFlow<NodePickerChoice?> = combine(_query, opened, _picks) { query, opened, picks ->
        opened?.let { NodePickerChoice(query, it.filter, picks.map(PeerSummary::address)) }
    }.stateIn(viewModelScope, SharingStarted.Eagerly, null)

    /** What to draw; null until the peers are read. */
    val listing: StateFlow<NodePickerListing?> = combine(peers, arrangement, this.environment) { peers, arrangement, environment ->
        NodePickerListing.of(peers, request.excluded, arrangement, environment.names, environment.collation)
    }.flowOn(Dispatchers.Default).stateIn(viewModelScope, SharingStarted.WhileSubscribed(STOP_TIMEOUT_MS), null)

    init {
        viewModelScope.launch {
            val first = peers.first()
            if (restored != null) {
                val known = first.associateBy { it.address }
                _picks.value = restored.picks.mapNotNull { known[it] ?: NodePickerListing.named(it) }
                opened.value = Opened(restored.filter)
                return@launch
            }
            val start = request.startingFilter
            val opening = withContext(Dispatchers.Default) {
                NodePickerListing.of(first, request.excluded, NodePickerArrangement(filter = start), environment.names, environment.collation)
            }
            opened.value = Opened(start.takeUnless { opening.isEmpty })
        }
        viewModelScope.launch {
            // A node chosen before it was heard takes the name it is then heard under.
            peers.collect { peers ->
                if (_picks.value.isEmpty()) return@collect
                val known = peers.associateBy { it.address }
                _picks.value = _picks.value.map { known[it.address] ?: it }
            }
        }
    }

    fun setEnvironment(environment: ListEnvironment) {
        this.environment.value = environment
    }

    fun setQuery(query: String) {
        _query.value = query
    }

    /** One filter at a time; choosing the chosen one again clears it. */
    fun toggleFilter(filter: PeerFilter) {
        val current = opened.value ?: return
        opened.value = Opened(filter.takeUnless { it == current.filter })
    }

    fun clearFilter() {
        if (opened.value != null) opened.value = Opened(null)
    }

    fun setSort(sort: PeerSort) {
        viewModelScope.launch {
            try {
                saveSort(sort.name)
            } catch (error: CancellationException) {
                throw error
            } catch (error: Exception) {
                // The order stays as it was: nothing to tell the user beyond the list not moving.
                AppLog.w(TAG, "sort not kept: ${error.javaClass.simpleName}")
            }
        }
    }

    /** Choose [peer], or let it go. One the list holds already, or has no room for, is left as it is. */
    fun toggle(peer: PeerSummary) {
        val picks = _picks.value
        _picks.value = when {
            picks.any { it.address == peer.address } -> picks.filterNot { it.address == peer.address }
            peer.address in request.chosen || peer.address in request.excluded || isFull(picks.size) -> picks
            else -> picks + peer
        }
    }

    /** Let [peer] go, if it is chosen. */
    fun remove(peer: PeerSummary) {
        _picks.value = _picks.value.filterNot { it.address == peer.address }
    }

    /** With [picked] nodes chosen, the list has no room for another. */
    fun isFull(picked: Int): Boolean = request.limit?.let { request.chosen.size + picked >= it } ?: false

    private companion object {
        const val TAG = "umsh.nodepicker"
        const val STOP_TIMEOUT_MS = 5_000L
    }
}
