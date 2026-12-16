package com.voria.umsh.features.remotemanagement

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.voria.umsh.app.AppRuntime
import com.voria.umsh.app.NodePickerUse
import com.voria.umsh.core.MobileAnnouncementKind
import com.voria.umsh.core.MobileAnnouncementReach
import com.voria.umsh.core.MobileApplyOutcome
import com.voria.umsh.core.MobileApplyResult
import com.voria.umsh.core.MobileDraftKind
import com.voria.umsh.core.MobileDraftReviewRecord
import com.voria.umsh.core.MobileKeyTable
import com.voria.umsh.core.MobileManagementDraft
import com.voria.umsh.core.MobileManagementOutcome
import com.voria.umsh.core.MobileRepeaterDraft
import com.voria.umsh.core.UlcpAlertState
import com.voria.umsh.core.UlcpDfuMode
import com.voria.umsh.core.UlcpManageCategory
import com.voria.umsh.core.draftPlace
import com.voria.umsh.core.draftPlaceFromPhone
import com.voria.umsh.core.draftSetPrecision
import com.voria.umsh.core.inspectPublicIdentityBytes
import com.voria.umsh.core.publicIdentityBytes
import com.voria.umsh.features.peers.nodepicker.NodePickerRequest
import com.voria.umsh.features.regions.RegionRequest
import com.voria.umsh.features.regions.RegionsOutcome
import com.voria.umsh.services.location.LocationGrant
import com.voria.umsh.services.mobilecore.AppLog
import com.voria.umsh.models.LocalIdentity
import com.voria.umsh.models.PeerSummary
import com.voria.umsh.services.radio.RadioSnapshot
import java.time.Instant
import kotlin.coroutines.cancellation.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.flatMapLatest
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

/**
 * A management page's ViewModel (§2.2): it opens its own lease on the
 * page's device as it is made, and releases it in [onCleared], once, when
 * the page leaves for good. Rotation keeps it, and with it the lease and
 * any command in flight; process death makes a new one, which opens the
 * device again from what was last read.
 */
@OptIn(ExperimentalCoroutinesApi::class)
open class ManagedPageViewModel(protected val runtime: AppRuntime, val target: ManageTarget) : ViewModel() {
    /** Where opening the device stands. */
    sealed interface Opening {
        data object Waiting : Opening

        /** The core would not open it: "Can't manage this device", with [error]'s sentence. */
        data class Failed(val error: Throwable) : Opening

        data class Open(val lease: ManagedDeviceLease) : Opening
    }

    /** In the runtime's scope, so a page that leaves while it opens still releases what it opened. */
    private val opening: Deferred<ManagedDeviceLease> = runtime.openManagement(target)

    private val _state = MutableStateFlow<Opening>(Opening.Waiting)
    val state: StateFlow<Opening> = _state.asStateFlow()

    /** The lease once open; null before, and when opening failed. */
    protected val lease: ManagedDeviceLease? get() = (_state.value as? Opening.Open)?.lease

    /** What the core last published about the device; null until the lease is open. */
    val view: StateFlow<ManagedView?> = _state
        .flatMapLatest { (it as? Opening.Open)?.lease?.view ?: flowOf(null) }
        .stateIn(viewModelScope, SharingStarted.Eagerly, null)

    /** The node the page is about: the peer by its address, or the companion's own identity. */
    val peer: StateFlow<PeerSummary?> = when (target) {
        is ManageTarget.Peer -> runtime.appState.map { state -> state?.peers?.firstOrNull { it.address == target.address } }
        is ManageTarget.Radio -> runtime.appState.map { state -> state?.peers?.firstOrNull { it.isCompanionRadio } }
        // The setup device's address arrives with its key, possibly after the page opened.
        ManageTarget.Setup -> combine(runtime.appState, runtime.setupDevice.flatMapLatest { it?.addresses ?: flowOf(null) }) { state, address ->
            address?.let { state?.peers?.firstOrNull { peer -> peer.address == address } }
        }
    }
        .distinctUntilChanged()
        .stateIn(viewModelScope, SharingStarted.Eagerly, null)

    val radio: StateFlow<RadioSnapshot?> = runtime.radio

    val now: StateFlow<Instant> = runtime.now

    /** Every node this phone knows, to name the ones a device reports. */
    val knownPeers: StateFlow<List<PeerSummary>> = runtime.appState
        .map { it?.peers.orEmpty() }
        .distinctUntilChanged()
        .stateIn(viewModelScope, SharingStarted.Eagerly, emptyList())

    private var openingJob: Job? = null
    private val _nodeToOpen = MutableStateFlow<String?>(null)

    /** A node the device reports whose page is to open, by address: here, so a rotation while it is recorded still opens it. The page opens it, then calls [nodeOpened]. */
    val nodeToOpen: StateFlow<String?> = _nodeToOpen.asStateFlow()

    /**
     * A node the device reports's page. One this phone has no record of is recorded
     * first, unsaved, as an opened link's is: a page is about a stored node.
     */
    fun openNode(address: String) {
        openingJob?.cancel()
        if (knownPeers.value.any { it.address == address }) {
            _nodeToOpen.value = address
            return
        }
        openingJob = viewModelScope.launch {
            try {
                _nodeToOpen.value = runtime.recordLinkPeer(address).await()
            } catch (error: CancellationException) {
                throw error
            } catch (error: Exception) {
                AppLog.w(TAG, "reported node not opened: ${error.javaClass.simpleName}")
            }
        }
    }

    fun nodeOpened() {
        _nodeToOpen.value = null
    }

    /**
     * The page is no longer shown (Back, a page above it, another tab; not
     * a rotation): a node still being recorded is let go, so its page never
     * opens later on an unrelated return to this one.
     */
    open fun pageHidden() {
        openingJob?.cancel()
        openingJob = null
        _nodeToOpen.value = null
    }

    init {
        viewModelScope.launch {
            _state.value = try {
                Opening.Open(opening.await())
            } catch (error: CancellationException) {
                throw error
            } catch (error: Exception) {
                Opening.Failed(error)
            }
        }
    }

    /**
     * [block] once the lease is open, called from a subclass's own `init`
     * after the fields it uses. Never from this constructor: a device
     * another lease already holds opens at once, and on the main
     * dispatcher's immediate path the block would run before a subclass's
     * fields exist.
     */
    protected fun whenOpen(block: (ManagedDeviceLease) -> Unit) {
        viewModelScope.launch {
            val lease = (state.first { it !is Opening.Waiting } as? Opening.Open)?.lease ?: return@launch
            // The companion's pages read over its link: a page restored before
            // the new runtime's radio attached waits for it, rather than asking
            // at once and being refused with no radio to send through (D-4).
            // Host state never decides it: only what offers the page does.
            if (target is ManageTarget.Radio) runtime.radio.first(target::isOfferedBy)
            block(lease)
        }
    }

    /** The page came (back) into view: what the core published meanwhile is read again. */
    fun shown() {
        lease?.reread()
    }

    fun cancel() {
        lease?.cancel()
    }

    fun dismissProblem() {
        lease?.dismissProblem()
    }

    override fun onCleared() {
        opening.invokeOnCompletion { cause -> if (cause == null) opening.getCompleted().release() }
    }
}

/**
 * Manage device's root page: the device's card, Find this device, and
 * Maintenance. The card is read on opening ([loadCard], which the core
 * answers from its cache over the mesh) and asked again only on Refresh.
 */
class ManageDeviceViewModel(runtime: AppRuntime, target: ManageTarget) : ManagedPageViewModel(runtime, target) {
    init {
        whenOpen { it.loadCard() }
    }

    private val _saving = MutableStateFlow(false)

    /** Save to Peers is writing. */
    val saving: StateFlow<Boolean> = _saving.asStateFlow()

    private val _saveFailure = MutableStateFlow<Throwable?>(null)

    /** Why the last Save to Peers did not happen. */
    val saveFailure: StateFlow<Throwable?> = _saveFailure.asStateFlow()

    /**
     * Save to Peers for a device reached through Change a device's
     * settings (board 3 note): offered while it is not saved, under the
     * name it reports. The role is left to what it advertises once heard.
     */
    @OptIn(ExperimentalCoroutinesApi::class)
    val saveAddress: StateFlow<String?> = (if (target == ManageTarget.Setup) runtime.setupDevice else flowOf(null))
        .flatMapLatest { device -> device?.takeIf { it.offersSaveToPeers }?.addresses ?: flowOf(null) }
        .stateIn(viewModelScope, SharingStarted.Eagerly, null)

    fun saveToPeers(name: String?) {
        val address = saveAddress.value ?: return
        if (_saving.value) return
        _saving.value = true
        _saveFailure.value = null
        viewModelScope.launch {
            try {
                runtime.saveAdministeredDevice(address, name?.takeIf { it.isNotBlank() }, null).await()
            } catch (error: Exception) {
                if (error is CancellationException) throw error
                AppLog.w(TAG, "setup device not saved to Peers: ${error.javaClass.simpleName}")
                _saveFailure.value = error
            } finally {
                _saving.value = false
            }
        }
    }

    fun dismissSaveFailure() {
        _saveFailure.value = null
    }

    fun refreshCard() {
        lease?.refreshCard()
    }

    fun toggleLocating() {
        val lease = lease ?: return
        lease.setAlert(if (lease.view.value.locating) UlcpAlertState.NONE else UlcpAlertState.LOCATE)
    }

    // A restart or erase confirmed while another command is in flight would
    // be queued behind it, not refused, so it is dropped here.
    fun restart() {
        val lease = lease ?: return
        if (!lease.view.value.busy) lease.restart()
    }

    fun factoryReset() {
        val lease = lease ?: return
        if (!lease.view.value.busy) lease.factoryReset()
    }
}

/**
 * One category's page: its reading, loaded on opening and asked again on
 * Refresh, and, for a category with settings, the editor's draft (iOS
 * `.draft` and `applyAndRebuild`): built once the reading exists, moved
 * onto each new reading with the edits kept, and rebuilt after an apply
 * the device answered. A write that never left the phone leaves the draft
 * as the only copy of what was asked for, so it stays.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class ManageCategoryViewModel(
    runtime: AppRuntime,
    target: ManageTarget,
    val category: UlcpManageCategory,
    /** The draft this page edits; null for one that only reports. MeshCore's page edits its own over Repeater's reading. */
    private val draftKind: MobileDraftKind? = CategoryTable.draftKind(category),
) : ManagedPageViewModel(runtime, target) {

    private val _draft = MutableStateFlow<MobileManagementDraft?>(null)

    /** The editor's draft; null before the reading exists, and for a category with nothing to set. */
    val draft: StateFlow<MobileManagementDraft?> = _draft.asStateFlow()

    /** What the core makes of [draft]: what Apply would write, what cannot be applied, and what to ask first. */
    val review: StateFlow<MobileDraftReviewRecord?> = combine(_draft, view) { draft, _ -> lease?.review(draft) }
        .stateIn(viewModelScope, SharingStarted.Eagerly, null)

    private fun opened(lease: ManagedDeviceLease) {
        // What a category covers follows from the card: a page that opens
        // on its own (restored after process death, or on an engine the
        // core made anew) reads the card first, which over the mesh is the
        // cache's.
        viewModelScope.launch {
            if (lease.view.value.card == null) lease.loadCard().await()
            lease.loadCategory(category)
        }
        val kind = draftKind ?: return
        viewModelScope.launch {
            lease.view
                .map { it.readings[category]?.revision }
                .distinctUntilChanged()
                .collect { _draft.value = lease.rebaseOrBuild(kind, _draft.value) }
        }
    }

    fun refresh() {
        lease?.refreshCategory(category)
    }

    /** An edit to the draft, as a field's control makes it. */
    fun edit(change: (MobileManagementDraft) -> MobileManagementDraft) {
        _draft.value = _draft.value?.let(change)
    }

    /** Edits thrown away on leaving: the next opening starts from the reading. */
    fun discard() {
        val kind = draftKind ?: return
        _draft.value = lease?.draft(kind)
    }

    private val _leaving = MutableStateFlow(false)

    /**
     * An Apply and go back the device answered as asked: the page leaves,
     * then calls [left]. Here rather than in the page's composition, so a
     * configuration change while the apply is outstanding still leaves.
     */
    val leaving: StateFlow<Boolean> = _leaving.asStateFlow()

    /**
     * Write the draft's edits; the draft is rebuilt from the reading once
     * the device answered. With [leaveAfter], [leaving] is set when the
     * device was left as the edits asked: a refused apply stays so the
     * row's refusal reads beside the value, and a failed or canceled one
     * stays because this page holds the only copy of the edits.
     */
    fun apply(leaveAfter: Boolean = false): Deferred<MobileApplyOutcome> {
        val lease = lease
        val draft = _draft.value
        val kind = draftKind
        val applying = if (lease == null || draft == null || kind == null) {
            CompletableDeferred(MobileApplyOutcome(answered = false, result = MobileApplyResult.NothingToApply))
        } else {
            lease.apply(draft)
        }
        viewModelScope.launch {
            val outcome = applying.await()
            if (outcome.answered && lease != null && kind != null) lease.draft(kind)?.let { _draft.value = it }
            if (leaveAfter && outcome.result.leaves()) _leaving.value = true
        }
        return applying
    }

    /** The page has left after Apply and go back. */
    fun left() {
        _leaving.value = false
    }

    fun resetCounters() {
        lease?.resetCounters()
    }

    // --- Time -----------------------------------------------------------

    /** Set from this phone: the clock written now, never staged for Apply (iOS `setClockNow`). */
    fun setClockNow() {
        lease?.setClockNow()
    }

    /** A zone chosen from the list: an edit, applied with the rest of the page. */
    fun chooseZone(rule: String) = edit { current ->
        (current as? MobileManagementDraft.Time)?.let { MobileManagementDraft.Time(it.draft.copy(tzRule = it.draft.tzRule.copy(text = rule))) }
            ?: current
    }

    /** This phone's own identity: Peer nodes' This phone row. */
    val phone: StateFlow<LocalIdentity> get() = runtime.identity

    // --- Bluetooth, Wi-Fi and Peer nodes: acted on at once, never staged for Apply ---

    fun clearBluetoothPairings() {
        lease?.clearBluetoothPairings()
    }

    fun scanNetworks() {
        lease?.scanNetworks()
    }

    /** Empty removes the PIN. Never kept or logged. `null` with no device to send it to. */
    fun setLimitsPin(pin: String): Deferred<MobileManagementOutcome>? = lease?.setLimitsPin(pin)

    /** A stored network tapped: the device joins it now. */
    fun joinKnownNetwork(ssid: ByteArray) {
        lease?.joinKnownNetwork(ssid)
    }

    fun disconnectNetwork() {
        lease?.disconnectNetwork()
    }

    fun setAutoJoin(ssid: ByteArray, autoJoin: Boolean) {
        lease?.setAutoJoin(ssid, autoJoin)
    }

    fun forgetNetwork(ssid: ByteArray) {
        lease?.forgetNetwork(ssid)
    }

    // Each is its own exchange with the device, sent as the whole table (iOS
    // `setPeers` and `setAdministrators`): what the reading lists, changed.

    /**
     * What a node picker needs to know to choose for [use]'s table; null
     * before the table is read. Never offered: the device itself, which is
     * no peer of its own, and this phone, which the page adds by itself
     * and which has its place while it is being added.
     */
    fun nodePickerRequest(use: NodePickerUse): NodePickerRequest? {
        val held = lease?.view?.value?.keys(use.keyTable) ?: return null
        val device = when (target) {
            is ManageTarget.Peer -> target.address
            is ManageTarget.Radio -> peer.value?.address
            ManageTarget.Setup -> runtime.setupDevice.value?.address
        }
        return NodePickerRequest(
            chosen = held.mapNotNullTo(LinkedHashSet()) { runCatching { inspectPublicIdentityBytes(it.key).canonicalAddress }.getOrNull() }
                .apply { if (use.keyTable in _joining.value) add(phone.value.address) },
            excluded = setOfNotNull(device, phone.value.address),
            limit = use.capacity,
        )
    }

    /** The nodes at [addresses] put on [table]; one already there stays as it is. */
    fun addNodes(table: MobileKeyTable, addresses: List<String>) {
        changeKeys(table) { held ->
            val keys = addresses.mapNotNull { runCatching { publicIdentityBytes(it) }.getOrNull() }
            held + keys.filter { key -> held.none { it.contentEquals(key) } }
        }
    }

    /** One entry taken off [table]. */
    fun removeKey(table: MobileKeyTable, key: ByteArray) {
        changeKeys(table) { held -> held.filterNot { it.contentEquals(key) } }
    }

    private val _joining = MutableStateFlow<Set<MobileKeyTable>>(emptySet())

    /** The tables this phone was just put on, until the device answers. */
    val joining: StateFlow<Set<MobileKeyTable>> = _joining.asStateFlow()

    /** This phone put on [table]: the one node no picker offers. */
    fun addThisPhone(table: MobileKeyTable) {
        if (table in _joining.value) return
        val key = runCatching { publicIdentityBytes(phone.value.address) }.getOrNull() ?: return
        val adding = changeKeys(table) { held -> if (held.any { it.contentEquals(key) }) held else held + key } ?: return
        _joining.value += table
        viewModelScope.launch {
            try {
                adding.await()
            } finally {
                _joining.value -= table
            }
        }
    }

    /** [change] made to what [table] holds; null, and nothing sent, before it is read. */
    private fun changeKeys(table: MobileKeyTable, change: (List<ByteArray>) -> List<ByteArray>): Deferred<MobileManagementOutcome>? {
        val lease = lease ?: return null
        val held = lease.view.value.keys(table) ?: return null
        return lease.setKeys(table, change(held.map { it.key }))
    }

    // --- Repeater -------------------------------------------------------

    /**
     * A suggestion accepted in Regions for this place: adopted only when
     * the draft still holds the list and tag it was computed against
     * (§2.3); otherwise dropped, since it is a whole list that would undo
     * whatever changed since.
     */
    fun adoptRegions(outcome: RegionsOutcome) = edit { current ->
        val repeater = (current as? MobileManagementDraft.Repeater)?.draft ?: return@edit current
        outcome.adoptedBy(repeater)?.let { MobileManagementDraft.Repeater(it) } ?: current.also {
            AppLog.i(TAG, "region suggestion dropped: the list changed since it was asked for")
        }
    }

    private val _findingPlaces = MutableStateFlow(false)

    /** Update based on location is reading what the device says of where it is. */
    val findingPlaces: StateFlow<Boolean> = _findingPlaces.asStateFlow()

    private val _regionRequest = MutableStateFlow<RegionRequest?>(null)

    /**
     * Regions for this place, ready to open: here rather than in the
     * page's composition, so a rotation while Identity and GNSS load
     * still opens it. The page opens it, then calls [regionRequestShown].
     */
    val regionRequest: StateFlow<RegionRequest?> = _regionRequest.asStateFlow()

    /**
     * Update based on location (§3.4): Identity and GNSS first, so the
     * places offered are the device's current ones (over the mesh, from
     * the cache, so nothing is asked of the device; over a local link, a
     * read), then Regions for this place over the draft's list and tag.
     */
    fun findPlaces() {
        val lease = lease ?: return
        if (_findingPlaces.value) return
        _findingPlaces.value = true
        findingJob = viewModelScope.launch {
            try {
                listOf(UlcpManageCategory.IDENTITY, UlcpManageCategory.GNSS)
                    .filter { lease.view.value.properties(it).isNotEmpty() }
                    .map { lease.loadCategory(it) }
                    .forEach { it.await() }
            } finally {
                _findingPlaces.value = false
            }
            val draft = (_draft.value as? MobileManagementDraft.Repeater)?.draft ?: return@launch
            _regionRequest.value = regionRequest(lease.view.value, draft)
        }
    }

    fun regionRequestShown() {
        _regionRequest.value = null
    }

    private var findingJob: Job? = null

    /**
     * An Update based on location still loading is let go too, so Regions
     * for this place never opens later on an unrelated return to the page.
     */
    override fun pageHidden() {
        super.pageHidden()
        findingJob?.cancel()
        findingJob = null
        _regionRequest.value = null
    }

    // --- Identity -------------------------------------------------------

    fun announce(kind: MobileAnnouncementKind, reach: MobileAnnouncementReach) {
        lease?.announce(kind, reach)
    }

    /**
     * A place the picker chose: the grid first, since it decides what the
     * place is written to, then the place, which the core rounds to the
     * decimals the fields show. Null [precision]: none was offered.
     */
    fun place(latitude: Double, longitude: Double, precision: Int?) = edit { current ->
        val identity = (current as? MobileManagementDraft.Identity)?.draft ?: return@edit current
        val gridded = precision?.let { draftSetPrecision(identity, it.toUByte()) } ?: identity
        MobileManagementDraft.Identity(draftPlace(gridded, latitude, longitude))
    }

    private val _readingPhone = MutableStateFlow(false)

    /** Use this phone's position is reading the phone. */
    val readingPhone: StateFlow<Boolean> = _readingPhone.asStateFlow()

    private val _phoneProblem = MutableStateFlow<PhoneProblem?>(null)

    /** Why the last Use this phone's position wrote nothing; null after one that wrote. */
    val phoneProblem: StateFlow<PhoneProblem?> = _phoneProblem.asStateFlow()

    /** What Android allows of this phone's location now. */
    val locationGrant: StateFlow<LocationGrant> get() = runtime.locationGrant

    /** A location dialog was answered: the grant is read again. */
    fun locationAnswered() = runtime.refreshLocationGrant()

    /** Only approximate location is allowed: nothing is written, and the Allow line shows (P4-D16). */
    fun needsPrecise() {
        _phoneProblem.value = PhoneProblem.NeedsPrecise
    }

    /**
     * Place the device where this phone is, with its height when the fix
     * states one (iOS `placeFromPhone`). Read only under a precise grant:
     * an approximate fix written as a device's position is what P4-D16
     * prevents, so one read under approximate writes nothing.
     */
    fun placeFromPhone() {
        if (_readingPhone.value) return
        runtime.refreshLocationGrant()
        if (runtime.locationGrant.value != LocationGrant.Precise) {
            if (runtime.locationGrant.value == LocationGrant.Approximate) needsPrecise()
            return
        }
        _readingPhone.value = true
        _phoneProblem.value = null
        viewModelScope.launch {
            val fix = try {
                runtime.phoneFixIfGranted()
            } finally {
                _readingPhone.value = false
            }
            when {
                fix == null -> _phoneProblem.value = PhoneProblem.Unavailable
                fix.approximate -> needsPrecise()
                else -> edit { current ->
                    (current as? MobileManagementDraft.Identity)?.let {
                        MobileManagementDraft.Identity(draftPlaceFromPhone(it.draft, fix.latitudeDegrees, fix.longitudeDegrees, fix.altitudeMeters))
                    } ?: current
                }
            }
        }
    }

    // Last in the class: on a device already open, [opened] runs before
    // this constructor returns, so every field above must exist by then.
    init {
        whenOpen(::opened)
    }
}

/**
 * Enter DFU mode (`manage-device.svg` 9): its own lease on the device. A
 * refusal shows under the dialog's button ([refusal]) and the dialog stays
 * open; a confirmed entry closes it. A refusal the device or the engine
 * gave is the engine's problem, so the page under the dialog shows it in
 * its strip too, as on iOS.
 */
class DfuViewModel(runtime: AppRuntime, target: ManageTarget) : ManagedPageViewModel(runtime, target) {
    private val _waiting = MutableStateFlow(false)

    /** The entry was asked for and has not been answered. */
    val waiting: StateFlow<Boolean> = _waiting.asStateFlow()

    private val _refusal = MutableStateFlow<com.voria.umsh.core.MobileManagementProblem?>(null)

    /** Why the last entry this dialog asked for failed; null before one, and after one that went through. */
    val refusal: StateFlow<com.voria.umsh.core.MobileManagementProblem?> = _refusal.asStateFlow()

    fun enter(mode: UlcpDfuMode) {
        val lease = lease ?: return
        if (_waiting.value) return
        _waiting.value = true
        _refusal.value = null
        val entering = lease.enterDfu(mode)
        viewModelScope.launch {
            val outcome = try {
                entering.await()
            } finally {
                _waiting.value = false
            }
            // A call the core refused outright (stopping, busy) is this
            // lease's alone, and no snapshot carries it: it shows here too.
            _refusal.value = (outcome as? com.voria.umsh.core.MobileManagementOutcome.Failed)?.problem
                ?: lease.view.value.refusedCall
        }
    }
}

/** Whether an apply leaves the device as the edits asked: then Apply and go back may leave. */
internal fun MobileApplyResult.leaves(): Boolean = when (this) {
    MobileApplyResult.Applied, MobileApplyResult.NothingToApply -> true
    MobileApplyResult.Invalid, MobileApplyResult.Refused, MobileApplyResult.Cancelled, MobileApplyResult.Skipped,
    is MobileApplyResult.Failed,
    -> false
}

/** What Regions for this place works from: [draft]'s list and tag, and the places [view]'s readings give. */
internal fun regionRequest(view: ManagedView, draft: MobileRepeaterDraft): RegionRequest {
    val identity = view.readings[UlcpManageCategory.IDENTITY]?.properties
    val fix = view.readings[UlcpManageCategory.GNSS]?.properties?.gnss
    return RegionRequest(
        regions = draft.regions.value,
        defaultRegion = RegionRequest.defaultCode(draft)?.let(ValueFormats::hex),
        advertisedCell = identity?.identLocation?.takeIf { it.isNotEmpty() }?.let(ValueFormats::hex),
        advertisedLatitude = identity?.identLatitudeDeg,
        advertisedLongitude = identity?.identLongitudeDeg,
        fixLatitude = fix?.latitudeDeg,
        fixLongitude = fix?.longitudeDeg,
        fixAccuracyDecimeters = fix?.accuracyDm?.toInt(),
        offersPhone = view.record.phoneStandsForDevice,
    )
}

private const val TAG = "umsh.manage"
