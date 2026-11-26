package com.voria.umsh.features.remotemanagement

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.voria.umsh.app.AppRuntime
import com.voria.umsh.core.MobileApplyOutcome
import com.voria.umsh.core.MobileApplyResult
import com.voria.umsh.core.MobileDraftKind
import com.voria.umsh.core.MobileDraftReviewRecord
import com.voria.umsh.core.MobileManagementDraft
import com.voria.umsh.core.UlcpAlertState
import com.voria.umsh.core.UlcpDfuMode
import com.voria.umsh.core.UlcpManageCategory
import com.voria.umsh.models.PeerSummary
import com.voria.umsh.services.radio.RadioSnapshot
import java.time.Instant
import kotlin.coroutines.cancellation.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.flatMapLatest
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
    val peer: StateFlow<PeerSummary?> = runtime.appState
        .map { state ->
            when (target) {
                is ManageTarget.Peer -> state?.peers?.firstOrNull { it.address == target.address }
                is ManageTarget.Radio -> state?.peers?.firstOrNull { it.isCompanionRadio }
            }
        }
        .distinctUntilChanged()
        .stateIn(viewModelScope, SharingStarted.Eagerly, null)

    val radio: StateFlow<RadioSnapshot?> = runtime.radio

    val now: StateFlow<Instant> = runtime.now

    init {
        viewModelScope.launch {
            _state.value = try {
                Opening.Open(opening.await())
            } catch (error: CancellationException) {
                throw error
            } catch (error: Exception) {
                Opening.Failed(error)
            }
            lease?.let(::opened)
        }
    }

    /** Called once the lease is open. */
    protected open fun opened(lease: ManagedDeviceLease) = Unit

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
    override fun opened(lease: ManagedDeviceLease) {
        lease.loadCard()
    }

    fun refreshCard() {
        lease?.refreshCard()
    }

    fun toggleLocating() {
        val lease = lease ?: return
        lease.setAlert(if (lease.view.value.locating) UlcpAlertState.NONE else UlcpAlertState.LOCATE)
    }

    fun restart() {
        lease?.restart()
    }

    fun factoryReset() {
        lease?.factoryReset()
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
) : ManagedPageViewModel(runtime, target) {
    /** The draft this category edits; null for one that only reports. */
    private val draftKind: MobileDraftKind? = CategoryTable.draftKind(category)

    private val _draft = MutableStateFlow<MobileManagementDraft?>(null)

    /** The editor's draft; null before the reading exists, and for a category with nothing to set. */
    val draft: StateFlow<MobileManagementDraft?> = _draft.asStateFlow()

    /** What the core makes of [draft]: what Apply would write, what cannot be applied, and what to ask first. */
    val review: StateFlow<MobileDraftReviewRecord?> = combine(_draft, view) { draft, _ -> lease?.review(draft) }
        .stateIn(viewModelScope, SharingStarted.Eagerly, null)

    override fun opened(lease: ManagedDeviceLease) {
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
