package com.voria.umsh.features.devicesetup

import androidx.compose.runtime.mutableStateListOf
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.voria.umsh.app.AppRuntime
import com.voria.umsh.app.NodePickerUse
import com.voria.umsh.core.MobileAppException
import com.voria.umsh.core.MobileDeviceSetupRecord
import com.voria.umsh.core.MobileRegionPositionRecord
import com.voria.umsh.core.MobileSetupDraft
import com.voria.umsh.core.MobileSetupGoal
import com.voria.umsh.core.MobileSetupRefusal
import com.voria.umsh.core.MobileSetupReviewRecord
import com.voria.umsh.core.MobileStagedDeviceRecord
import com.voria.umsh.core.draftAdoptRegions
import com.voria.umsh.core.publicIdentityBytes
import com.voria.umsh.features.onboarding.FoundRadio
import com.voria.umsh.features.onboarding.RadioScanSource
import com.voria.umsh.features.peers.nodepicker.NodePickerRequest
import com.voria.umsh.features.regions.RegionRequest
import com.voria.umsh.features.regions.RegionsOutcome
import com.voria.umsh.features.remotemanagement.ValueFormats
import com.voria.umsh.features.remotemanagement.capacity
import com.voria.umsh.services.location.LocationGrant
import com.voria.umsh.services.mobilecore.AppLog
import com.voria.umsh.services.radio.AdminFailure
import com.voria.umsh.services.radio.AdminFailureException
import com.voria.umsh.services.radio.AdminSessionEnd
import com.voria.umsh.services.radio.AdministeredSession
import com.voria.umsh.services.radio.AdministrativeConnector
import com.voria.umsh.services.radio.CompanionAssociations
import com.voria.umsh.services.radio.ConfirmationPage
import com.voria.umsh.services.radio.ConnectOutcome
import com.voria.umsh.services.radio.HeardRadio
import com.voria.umsh.services.radio.ScannedRadioConnector
import com.voria.umsh.services.radio.StagedAdministeredDevices
import com.voria.umsh.services.regions.RegionService
import kotlin.coroutines.cancellation.CancellationException
import java.util.UUID
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** What the goal chooser offers (iOS `DeviceSetupIntent`): two setup goals, and a device's settings as they stand. */
enum class SetupIntent(val goal: MobileSetupGoal?) {
    Tracker(MobileSetupGoal.TRACKER),
    Repeater(MobileSetupGoal.REPEATER),

    /** Not a goal in the core: Manage device over a lazily attached session. */
    ChangeSettings(null),
}

/** A page of the flow's own stack (§3.8). Not saved: process death ends the session, and the flow opens at the goal chooser. */
sealed interface SetupStep {
    data object Goal : SetupStep

    data object Scan : SetupStep

    data object Connecting : SetupStep

    data object Form : SetupStep

    /** The radio profile's editor, above the form. */
    data object Radio : SetupStep

    /** The device set up: in the form's place (board 6). */
    data object Result : SetupStep
}

/** A device the list offers: a staged one, or one the Bluetooth scan heard. */
data class SetupDeviceRow(
    val id: String,
    val name: String?,
    /** The model it advertises (`boards.json`); null for a staged device or one that gives none. */
    val modelId: Int?,
    /** This phone's radio: listed, never chosen. */
    val isCompanion: Boolean,
    /** This phone associated it and it is not the companion: long press offers Remove (P4-D9). */
    val removable: Boolean,
)

/** Why the list is shown again, under it (board 2). */
sealed interface SetupListProblem {
    data class Refused(val refusal: MobileSetupRefusal) : SetupListProblem

    data class Failure(val failure: AdminFailure) : SetupListProblem
}

/** A dialog the flow puts up. */
sealed interface SetupDialog {
    /** The session failed once attached (P4-M2's `Failed`): then the goal chooser. */
    data class SessionFailed(val failure: AdminFailure, val details: String) : SetupDialog

    /** A device attached under a goal but did not report its settings (board 3 note): then the list. */
    data object NotReported : SetupDialog

    /** "Check the device" (board 7): the form stays as it was. */
    data class Check(val outcome: SetupOutcome, val details: String) : SetupDialog
}

/** What the automatic region fill did (P4-D17), kept so it can be said and undone (iOS `AutomaticSuggestion`). */
data class RegionFill(
    val datasetVersion: String,
    /** The list the fill left; empty when it found nothing. */
    val filled: List<String>,
    val displacedRegions: List<String>,
    val displacedDefault: String,
)

/**
 * Where the flow finds devices and what it reaches beyond the runtime:
 * staged devices while staging is on, else the Bluetooth scan over the
 * administrative connector.
 */
class SetupServices(
    /** Staging's devices; null off staging. */
    val staged: StagedAdministeredDevices?,
    /** The Bluetooth scan for the list, over [connector]; null in staging. */
    val search: ((ScannedRadioConnector) -> RadioScanSource)?,
    val connector: AdministrativeConnector?,
    val associations: CompanionAssociations?,
    /** This phone's radio's Bluetooth address: listed, never chosen. */
    val companionAddress: String?,
    val regions: RegionService,
    /** A setup handle as the flow drives it: the core's, or a test's over it (P4-D7). */
    val session: (com.voria.umsh.core.MobileDeviceSetup) -> SetupSession,
    /** Awaited before an attach starts: a test holds it to rotate during Connecting. */
    val beforeAttach: suspend () -> Unit,
    /** Teardown outlives the flow (`onCleared` cannot suspend): the application's scope. */
    val background: CoroutineScope,
)

/**
 * Device setup's flow holder and the owner of its administrative session
 * (§2.3, §3.8; iOS `AdminFlowController` and `DeviceSetupModel`). Scoped to
 * the `DeviceSetup` entry, so it survives rotation and is cleared exactly
 * once, when the flow leaves; a connect in flight is its own, never a
 * page's, so a rotation keeps the one attempt. Process death ends the
 * session: a restored flow opens at the goal chooser with nothing held.
 *
 * Every rule about the device (the goal's sections, the values it can
 * take, the apply and its readback) is the core's, through [SetupSession].
 */
class DeviceSetupViewModel(private val runtime: AppRuntime, private val services: SetupServices) : ViewModel() {
    /** The flow's own stack; the goal chooser at its root. */
    val steps = mutableStateListOf<SetupStep>(SetupStep.Goal)

    private val _intent = MutableStateFlow(SetupIntent.Repeater)
    val intent: StateFlow<SetupIntent> = _intent.asStateFlow()

    /** Staging lists its devices; Bluetooth lists what [search] hears. */
    val staging: Boolean get() = services.staged != null

    val stagedDevices: List<MobileStagedDeviceRecord> by lazy { services.staged?.devices().orEmpty() }

    /** The Bluetooth scan the list shows; null in staging. Its connections only hand off (CDM), never attach. */
    val search: RadioScanSource? = services.search?.invoke(ScannedRadioConnector(::handOff))

    private val _associated = MutableStateFlow<Set<String>>(emptySet())

    /** The devices this phone associated (uppercase addresses), read as the list opens. */
    val associated: StateFlow<Set<String>> = _associated.asStateFlow()

    val companionAddress: String? get() = services.companionAddress

    private val _problem = MutableStateFlow<SetupListProblem?>(null)
    val problem: StateFlow<SetupListProblem?> = _problem.asStateFlow()

    private val _connectingName = MutableStateFlow<String?>(null)

    /** The device being connected, named at the tap: the list is gone by the time anything says which. */
    val connectingName: StateFlow<String?> = _connectingName.asStateFlow()

    private val _dialog = MutableStateFlow<SetupDialog?>(null)
    val dialog: StateFlow<SetupDialog?> = _dialog.asStateFlow()

    private val _snapshot = MutableStateFlow<MobileDeviceSetupRecord?>(null)

    /** What the goal decided and the device reported; null with no device under a goal. */
    val snapshot: StateFlow<MobileDeviceSetupRecord?> = _snapshot.asStateFlow()

    private val _draft = MutableStateFlow<MobileSetupDraft?>(null)
    val draft: StateFlow<MobileSetupDraft?> = _draft.asStateFlow()

    private val _review = MutableStateFlow<MobileSetupReviewRecord?>(null)
    val review: StateFlow<MobileSetupReviewRecord?> = _review.asStateFlow()

    private val _applying = MutableStateFlow(false)

    /** Set up is writing: the form locks, and Back, Up and close are blocked. */
    val applying: StateFlow<Boolean> = _applying.asStateFlow()

    private val _result = MutableStateFlow<SetupOutcome.Done?>(null)

    /** The result page's: set up, and whether the clock was set. */
    val result: StateFlow<SetupOutcome.Done?> = _result.asStateFlow()

    private val _visit = MutableStateFlow(UUID.randomUUID().toString())

    /**
     * Names the device the form is over, new each time one is let go: the
     * pages over a device key their saved state with it, so the next
     * device's form never opens on the last one's scroll or open menu.
     */
    val visit: StateFlow<String> = _visit.asStateFlow()

    private val _fill = MutableStateFlow<RegionFill?>(null)
    val fill: StateFlow<RegionFill?> = _fill.asStateFlow()

    private val _filling = MutableStateFlow(false)

    /** Looking up the regions around this phone. */
    val filling: StateFlow<Boolean> = _filling.asStateFlow()

    private val _openManagement = MutableStateFlow(false)

    /** Manage device should open over this session; the flow opens it, then calls [managementOpened]. */
    val openManagement: StateFlow<Boolean> = _openManagement.asStateFlow()

    private val _saving = MutableStateFlow(false)
    val saving: StateFlow<Boolean> = _saving.asStateFlow()

    private val _saveFailure = MutableStateFlow<Throwable?>(null)

    /** Why the last Save to Peers did not happen. */
    val saveFailure: StateFlow<Throwable?> = _saveFailure.asStateFlow()

    /** The address the device's key names, for Save to Peers; null before it is known, or with none. */
    val deviceAddress: String? get() = attached?.device?.address

    /** The device's own name, as the session reports it. */
    val deviceName: String? get() = attached?.session?.device?.value?.name

    /**
     * The radio profile a set-up device is put on, read from this phone's
     * radio once, when the flow opens: a profile that changed halfway
     * through would leave the operator not knowing which one a device got.
     */
    private val companion = viewModelScope.async { runtime.setupCompanion() }

    /** The session the flow holds, once a device attached. */
    private class Attached(val session: AdministeredSession, val device: SetupDevice, val watcher: Job, val follower: Job) {
        var setup: SetupSession? = null

        /** Manage device has shown over it: its leaving is what lets a Change a device's settings device go. */
        var managed = false

        /** Manage device came from Review all settings, over a device set up: leaving it returns to the result. */
        var reviewing = false
    }

    private var attached: Attached? = null

    /** The connect in flight: its own, so a rotation keeps it. */
    private var attempt: Job? = null

    /** A Bluetooth handoff attach has not taken yet: let go if the flow leaves before it does. */
    private var handoff: AdministrativeConnector.Handoff.HandedOff? = null

    // --- The goal chooser and the list ------------------------------------

    fun choose(intent: SetupIntent) {
        _intent.value = intent
        _problem.value = null
        steps.clear()
        steps.addAll(listOf(SetupStep.Goal, SetupStep.Scan))
    }

    /** The list is shown: what this phone associated is read again (binder calls, off the main thread). */
    fun listShown() {
        val associations = services.associations ?: return
        viewModelScope.launch {
            _associated.value = withContext(Dispatchers.IO) {
                runCatching { associations.inventory().keys.mapTo(HashSet()) { it.uppercase() } }.getOrNull().orEmpty()
            }
        }
    }

    /** A staged device chosen. */
    fun choose(device: MobileStagedDeviceRecord) {
        val staged = services.staged ?: return
        if (attempt != null || attached != null) return
        start(device.name) { lazy -> staged.attach(device.linkId, lazy) }
    }

    /** Remove a device this phone associated and is not using as its companion (P4-D9): disassociated, and on API 36 unbonded. */
    fun remove(row: SetupDeviceRow) {
        val associations = services.associations ?: return
        if (!row.removable) return
        viewModelScope.launch {
            withContext(Dispatchers.IO) {
                associations.associationFor(row.id)?.let { id ->
                    runCatching { associations.release(id) }
                        .onFailure { AppLog.w(TAG, "setup: not removed: ${it.javaClass.simpleName}") }
                }
            }
            listShown()
            search?.let {
                it.stop()
                it.start()
            }
        }
    }

    /**
     * A row the Bluetooth scan heard, tapped: Android's confirmation runs
     * here, in the scan's own scope (CDM only); the attach that follows is
     * this flow's, never the list's, since leaving the list stops the scan.
     */
    private suspend fun handOff(radio: HeardRadio, page: ConfirmationPage): ConnectOutcome {
        val connector = services.connector ?: return ConnectOutcome.Declined
        if (attempt != null || attached != null) return ConnectOutcome.Declined
        _problem.value = null
        return when (val handed = connector.associate(radio, page)) {
            is AdministrativeConnector.Handoff.HandedOff -> {
                handoff = handed
                start(radio.advertisement.name) { lazy ->
                    connector.attach(handed, lazy).also { handoff = null }
                }
                ConnectOutcome.Connected
            }
            AdministrativeConnector.Handoff.Declined -> ConnectOutcome.Declined
            is AdministrativeConnector.Handoff.Failed -> {
                _problem.value = SetupListProblem.Failure(handed.failure)
                // Said under the list here, not by the scan.
                ConnectOutcome.Declined
            }
        }
    }

    /** Push Connecting and attach, fully for a goal and lazily to change a device's settings. */
    private fun start(name: String?, attach: suspend (lazy: Boolean) -> AdministeredSession) {
        _connectingName.value = name
        _problem.value = null
        val intent = _intent.value
        steps.clear()
        steps.addAll(listOf(SetupStep.Goal, SetupStep.Scan, SetupStep.Connecting))
        // The attempt stays [attempt] until the device is held or let go, so
        // Back at any point of it cancels it, and nothing is left half held.
        val job = viewModelScope.launch(start = CoroutineStart.LAZY) {
            try {
                val session = try {
                    services.beforeAttach()
                    attach(intent.goal == null)
                } catch (error: AdminFailureException) {
                    refuse(SetupListProblem.Failure(error.failure))
                    return@launch
                }
                val phoneNodeKey = try {
                    runtime.phoneNodeKey()
                } catch (error: Exception) {
                    if (error is CancellationException) {
                        // Called off before the device was held: the session is nobody's.
                        withContext(NonCancellable + Dispatchers.IO) { session.close() }
                        throw error
                    }
                    AppLog.w(TAG, "setup: this phone's node key unknown: ${error.javaClass.simpleName}")
                    null
                }
                if (steps.lastOrNull() != SetupStep.Connecting) {
                    // The operator left while it attached: let it go.
                    withContext(NonCancellable + Dispatchers.IO) { session.close() }
                    return@launch
                }
                attachedTo(session, intent, phoneNodeKey)
            } finally {
                if (attempt === coroutineContext.job) attempt = null
            }
        }
        attempt = job
        job.start()
    }

    /** Hold the device at once (nothing suspends before it is held), then set it up under a goal. */
    private suspend fun attachedTo(session: AdministeredSession, intent: SetupIntent, phoneNodeKey: ByteArray?) {
        val device = SetupDevice(session, phoneNodeKey, offersSaveToPeers = intent.goal == null)
        val watcher = viewModelScope.launch { ended(session.end.filterNotNull().first()) }
        val follower = viewModelScope.launch { device.managementShown.collect(::managementShown) }
        val held = Attached(session, device, watcher, follower)
        attached = held
        runtime.holdSetupDevice(device)
        val goal = intent.goal
        if (goal == null) {
            // Change a device's settings: Manage device over this session.
            _openManagement.value = true
            return
        }
        val setup = try {
            services.session(runtime.setUpDevice(session.driver, goal, companion.await(), phoneNodeKey))
        } catch (error: Exception) {
            if (error is CancellationException) throw error
            // Let go meanwhile (the session ended): the flow already shows where it went.
            if (attached !== held) return
            AppLog.w(TAG, "setup: not started: ${error.javaClass.simpleName}")
            refuse(SetupListProblem.Failure(AdminFailure.RadioNotFound))
            return
        }
        if (attached !== held) {
            setup.release()
            return
        }
        held.setup = setup
        if (steps.lastOrNull() != SetupStep.Connecting) {
            letGo()
            return
        }
        val record = setup.snapshot() ?: return
        val refusal = record.refusal
        val draft = setup.draft()
        when {
            refusal == MobileSetupRefusal.NOT_REPORTED || (refusal == null && draft == null) -> {
                letGo()
                backToList()
                _dialog.value = SetupDialog.NotReported
            }
            refusal != null -> refuse(SetupListProblem.Refused(refusal))
            draft != null -> {
                _snapshot.value = record
                _draft.value = draft
                _review.value = setup.review(draft)
                steps.clear()
                steps.addAll(listOf(SetupStep.Goal, SetupStep.Scan, SetupStep.Form))
                if (record.suggestsRegionsFromPhone) fillRegions()
            }
        }
    }

    /**
     * Back to the list with why this device will not do, able to pick
     * another: the session goes first, then the scan starts over.
     */
    private fun refuse(problem: SetupListProblem) {
        letGo()
        backToList()
        _problem.value = problem
    }

    private fun backToList() {
        steps.clear()
        steps.addAll(listOf(SetupStep.Goal, SetupStep.Scan))
    }

    // --- Leaving --------------------------------------------------------

    /** Back, as the flow's stack takes it; false at the goal chooser, where Back leaves the flow. */
    fun back(): Boolean {
        if (_applying.value) return true
        when (steps.lastOrNull()) {
            null, SetupStep.Goal -> return false
            SetupStep.Scan -> {
                _problem.value = null
                steps.clear()
                steps.add(SetupStep.Goal)
            }
            // Back is the cancel: the attach fails and unwinds through its error path.
            SetupStep.Connecting -> {
                cancelAttempt()
                letGo()
                backToList()
            }
            SetupStep.Form, SetupStep.Result -> {
                letGo()
                backToList()
            }
            SetupStep.Radio -> steps.removeAt(steps.lastIndex)
        }
        return true
    }

    /** Set up another device: this one is let go, and the goal chooser shows. */
    fun setUpAnother() {
        letGo()
        steps.clear()
        steps.add(SetupStep.Goal)
    }

    private fun cancelAttempt() {
        attempt?.cancel()
        attempt = null
        handoff?.let { handed ->
            handoff = null
            services.connector?.let { connector -> services.background.launch { connector.release(handed) } }
        }
    }

    /**
     * Let go of the device: the setup released, the session withdrawn from
     * the runtime (pages naming it close), then the link closed and the
     * driver stopped, off the main thread. Safe more than once.
     */
    private fun letGo() {
        val held = attached ?: run {
            resetDevice()
            return
        }
        attached = null
        held.watcher.cancel()
        held.follower.cancel()
        held.setup?.release()
        runtime.releaseSetupDevice(held.device)
        services.background.launch(Dispatchers.IO) { held.session.close() }
        resetDevice()
    }

    private fun resetDevice() {
        _applying.value = false
        _visit.value = UUID.randomUUID().toString()
        _snapshot.value = null
        _draft.value = null
        _review.value = null
        _result.value = null
        _fill.value = null
        _filling.value = false
        _openManagement.value = false
        _saveFailure.value = null
        fillJob?.cancel()
        fillJob = null
    }

    /**
     * The session ended. A DFU entry is shown on Manage device first, and
     * the flow returns to the goal chooser once that page leaves; every
     * other `Ended` returns there quietly; `Failed` says why first.
     */
    private fun ended(end: AdminSessionEnd) {
        val held = attached ?: return
        if (end is AdminSessionEnd.Ended && end.reason == AdminSessionEnd.Reason.Dfu && held.device.managementShown.value) return
        // A setup still being made over it is called off; an apply under way
        // runs to its end in the core, and its result is dropped.
        cancelAttempt()
        letGo()
        steps.clear()
        steps.add(SetupStep.Goal)
        if (end is AdminSessionEnd.Failed) {
            _dialog.value = SetupDialog.SessionFailed(end.failure, "admin session failed: ${end.problem}")
        }
    }

    // --- Manage device --------------------------------------------------

    fun managementOpened() {
        _openManagement.value = false
    }

    /** Review all settings: Manage device over this same session, above the result. */
    fun reviewAllSettings() {
        val held = attached ?: return
        held.reviewing = true
        _openManagement.value = true
    }

    private fun managementShown(shown: Boolean) {
        val held = attached ?: return
        if (shown) {
            held.managed = true
            return
        }
        if (!held.managed) return
        held.managed = false
        val end = held.session.end.value
        when {
            // DFU entered: shown on Manage device, and Back from it leaves to the goal chooser.
            end != null -> ended(end)
            held.reviewing -> held.reviewing = false
            // Back out of a device whose settings were being changed: it is let go.
            else -> {
                letGo()
                backToList()
            }
        }
    }

    // --- The form -------------------------------------------------------

    /** An edit to the draft; reviewed at once, as every change is. */
    fun edit(change: (MobileSetupDraft) -> MobileSetupDraft) {
        if (_applying.value) return
        val setup = attached?.setup ?: return
        val current = _draft.value ?: return
        val next = change(current)
        _draft.value = next
        _review.value = setup.review(next)
    }

    fun setPhoneAdministers(administers: Boolean) {
        val setup = attached?.setup ?: return
        edit { setup.setPhoneAdministers(it, administers) }
    }

    /**
     * What a node picker needs to know to choose administrators, with
     * [listed] already among them. Never offered: the device itself, and
     * this phone, which has its switch.
     */
    fun administratorPickerRequest(listed: Set<String>) = NodePickerRequest(
        chosen = listed,
        excluded = setOfNotNull(attached?.device?.address, runtime.identity.value.address),
        limit = NodePickerUse.DeviceAdministrators.capacity,
    )

    /** The nodes at [addresses] put on the draft's list. */
    fun addAdministrators(addresses: List<String>) {
        val setup = attached?.setup ?: return
        val keys = addresses.mapNotNull { runCatching { publicIdentityBytes(it) }.getOrNull() }
        edit { draft -> keys.fold(draft) { listed, key -> setup.addAdministrator(listed, key) } }
    }

    fun removeAdministrator(key: ByteArray) {
        val setup = attached?.setup ?: return
        edit { setup.removeAdministrator(it, key) }
    }

    fun openRadioEditor() {
        if (steps.lastOrNull() == SetupStep.Form) steps.add(SetupStep.Radio)
    }

    /** Set up: configure, read back, edit the administrators, set the clock, verify (one apply in the core). */
    fun apply() {
        val held = attached ?: return
        val setup = held.setup ?: return
        val draft = _draft.value ?: return
        if (_applying.value || _review.value?.canApply != true) return
        _applying.value = true
        viewModelScope.launch {
            try {
                val outcome = try {
                    setup.apply(draft)
                } catch (error: MobileAppException) {
                    AppLog.w(TAG, "setup: apply refused: ${error.javaClass.simpleName}")
                    null
                }
                // Let go while it wrote (the session ended): the goal chooser,
                // and whatever said why, stand; the result is nobody's.
                if (attached !== held) return@launch
                if (outcome == null) {
                    setup.snapshot()?.let { _snapshot.value = it }
                    _review.value = setup.review(draft)
                    return@launch
                }
                _draft.value = outcome.draft
                setup.snapshot()?.let { _snapshot.value = it }
                _review.value = setup.review(outcome.draft)
                when (val shown = SetupOutcome.of(outcome.result)) {
                    is SetupOutcome.Done -> {
                        _result.value = shown
                        steps.clear()
                        steps.addAll(listOf(SetupStep.Goal, SetupStep.Scan, SetupStep.Result))
                    }
                    null -> Unit
                    else -> _dialog.value = SetupDialog.Check(shown, "setup: ${outcome.result}")
                }
            } finally {
                // A device let go meanwhile cleared it already, and another may be applying now.
                if (attached === held) _applying.value = false
            }
        }
    }

    val canApply: Boolean get() = _review.value?.canApply == true && !_applying.value && attached?.session?.end?.value == null

    fun dismissDialog() {
        _dialog.value = null
    }

    fun dismissSaveFailure() {
        _saveFailure.value = null
    }

    // --- Save to Peers --------------------------------------------------

    /**
     * Record the device in Peers under the role it now advertises
     * ([role]'s code; null keeps the kind it is already filed under).
     */
    fun saveToPeers(name: String?, role: Int?) {
        val address = deviceAddress ?: return
        if (_saving.value) return
        _saving.value = true
        _saveFailure.value = null
        viewModelScope.launch {
            try {
                runtime.saveAdministeredDevice(address, name?.takeIf { it.isNotBlank() }, role).await()
            } catch (error: Exception) {
                if (error is CancellationException) throw error
                AppLog.w(TAG, "setup: not saved to Peers: ${error.javaClass.simpleName}")
                _saveFailure.value = error
            } finally {
                _saving.value = false
            }
        }
    }

    // --- Routing regions ------------------------------------------------

    private var fillJob: Job? = null

    /**
     * Fill the regions in from where this phone is, once, and only under a
     * location grant already given (P4-D17): the whole proposed list, with
     * what it displaced kept for Undo.
     */
    private fun fillRegions() {
        if (runtime.locationGrant.value == LocationGrant.None) return
        _filling.value = true
        fillJob = viewModelScope.launch {
            try {
                val fix = runtime.phoneFixIfGranted() ?: return@launch
                val repeater = _draft.value?.repeater ?: return@launch
                val position = MobileRegionPositionRecord(fix.latitudeDegrees, fix.longitudeDegrees, null, fix.accuracyMeters?.takeIf { it > 0 })
                services.regions.load()
                val proposal = services.regions.propose(position, repeater.regions.value, RegionRequest.defaultCode(repeater))
                val now = _draft.value ?: return@launch
                if (now.repeater != repeater) return@launch
                val adopted = draftAdoptRegions(repeater, proposal.replace.regions, proposal.replace.defaultRegion)
                _fill.value = RegionFill(proposal.lookup.datasetVersion, adopted.regions.value, repeater.regions.value, repeater.defaultRegion.text)
                edit { it.copy(repeater = adopted) }
            } catch (error: Exception) {
                if (error is CancellationException) throw error
                AppLog.w(TAG, "setup: regions not filled: ${error.javaClass.simpleName}")
            } finally {
                _filling.value = false
            }
        }
    }

    /** Undo: what the device was holding, list and tag together. */
    fun undoFill() {
        val fill = _fill.value ?: return
        edit {
            it.copy(
                repeater = it.repeater.copy(
                    regions = it.repeater.regions.copy(value = fill.displacedRegions),
                    defaultRegion = it.repeater.defaultRegion.copy(text = fill.displacedDefault),
                ),
            )
        }
    }

    /** Update based on location's request: the draft's list and tag, and the places the device gives. */
    fun regionRequest(): RegionRequest? {
        val repeater = _draft.value?.repeater ?: return null
        val advertised = _snapshot.value?.reported?.identPosition
        val fix = attached?.session?.device?.value?.position
        return RegionRequest(
            regions = repeater.regions.value,
            defaultRegion = RegionRequest.defaultCode(repeater)?.let(ValueFormats::hex),
            advertisedCell = advertised?.location?.takeIf { it.isNotEmpty() }?.let(ValueFormats::hex),
            advertisedLatitude = advertised?.latitudeDeg,
            advertisedLongitude = advertised?.longitudeDeg,
            fixLatitude = fix?.latitude,
            fixLongitude = fix?.longitude,
            fixAccuracyDecimeters = fix?.accuracyMeters?.let { (it * 10).toInt() },
            // Over Bluetooth the phone is within a few meters of the device.
            offersPhone = true,
        )
    }

    /** A suggestion accepted in Regions for this place, adopted only on the base it was computed against (§2.3). */
    fun adoptRegions(outcome: RegionsOutcome) = edit { draft ->
        outcome.adoptedBy(draft.repeater)?.let { draft.copy(repeater = it) } ?: draft.also {
            AppLog.i(TAG, "region suggestion dropped: the list changed since it was asked for")
        }
    }

    // --- Teardown -------------------------------------------------------

    override fun onCleared() {
        val pending = handoff
        val held = attached
        attempt?.cancel()
        attached = null
        handoff = null
        search?.stop()
        // Off the main thread, in the application's scope: onCleared cannot suspend.
        services.background.launch(Dispatchers.IO) {
            held?.let {
                it.watcher.cancel()
                it.follower.cancel()
                it.setup?.release()
                runtime.releaseSetupDevice(it.device)
                it.session.close()
            }
            pending?.let { services.connector?.release(it) }
        }
    }

    /** Whether this row can be chosen: not this phone's radio, and nothing else connecting. */
    fun choosable(row: SetupDeviceRow): Boolean = !row.isCompanion && attempt == null && attached == null

    companion object {
        private const val TAG = "umsh.setup"

        /** The scan's row as the list shows it. */
        fun row(radio: FoundRadio, companion: String?, associated: Set<String>): SetupDeviceRow {
            val isCompanion = companion != null && radio.id.equals(companion, ignoreCase = true)
            return SetupDeviceRow(
                id = radio.id,
                name = radio.name,
                modelId = radio.modelId,
                isCompanion = isCompanion,
                removable = !isCompanion && radio.id.uppercase() in associated,
            )
        }
    }
}
