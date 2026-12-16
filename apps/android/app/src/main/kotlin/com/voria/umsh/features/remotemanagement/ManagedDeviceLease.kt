package com.voria.umsh.features.remotemanagement

import com.voria.umsh.core.MobileAnnouncementKind
import com.voria.umsh.core.MobileAnnouncementReach
import com.voria.umsh.core.MobileAppException
import com.voria.umsh.core.MobileApplyOutcome
import com.voria.umsh.core.MobileApplyResult
import com.voria.umsh.core.MobileCategoryReadingRecord
import com.voria.umsh.core.MobileDraftKind
import com.voria.umsh.core.MobileDraftReviewRecord
import com.voria.umsh.core.MobileCompanionHostRecord
import com.voria.umsh.core.MobileKeyEntryRecord
import com.voria.umsh.core.MobileKeyTable
import com.voria.umsh.core.MobileManagedDevice
import com.voria.umsh.core.MobileManagedDeviceRecord
import com.voria.umsh.core.MobileManagementDraft
import com.voria.umsh.core.MobileManagementOutcome
import com.voria.umsh.core.MobileManagementProblem
import com.voria.umsh.core.MobilePropertyState
import com.voria.umsh.core.MobileRefusal
import com.voria.umsh.core.MobileWifiOutcome
import com.voria.umsh.core.UlcpAlertState
import com.voria.umsh.core.UlcpDfuMode
import com.voria.umsh.core.UlcpManageCategory
import com.voria.umsh.services.mobilecore.AppLog
import com.voria.umsh.services.radio.AdminSessionEnd
import com.voria.umsh.services.radio.AdministeredSession
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

/**
 * One page's handle on a device being managed (§2.2): a thin view over the
 * core's `MobileManagedDevice`, which holds the queue, the cache, the
 * readings and every rule about them (iOS `ManageDeviceModel`).
 *
 * Every page on a device holds a lease of its own; the core shares one
 * engine between them, so a reading one page asked for shows on all.
 * The lease follows the device in the runtime's scope, never a page's: an
 * answer that lands while the page is in the background still updates
 * [view]. Commands run there too and come back as `Deferred`s, so a page
 * that goes away cancels nothing it asked for; only [cancel] and [release]
 * do. The page's owner [release]s it once, which also frees the native
 * handle at once rather than leaving it to the Cleaner.
 */
class ManagedDeviceLease internal constructor(
    private val device: MobileManagedDevice,
    private val scope: CoroutineScope,
    changes: Flow<Set<ULong>>,
    private val onReleased: () -> Unit = {},
    /** Run once, when the device confirms firmware update entry (iOS `onEnteredDfu`). */
    private val onEnteredDfu: () -> Unit = {},
    /**
     * The administrative session the device is managed over (device setup),
     * told before a command whose success takes the device away, so that
     * loss ends the session as asked rather than failing it.
     */
    private val session: AdministeredSession? = null,
) {
    /** The engine's id, as the core's change notices name it. */
    val id: ULong = device.id()

    private val released = AtomicBoolean(false)
    private val lock = Any()

    /** A call the core refused outright (the core stopping, say), which no snapshot carries. */
    @Volatile
    private var refusedCall: MobileManagementProblem? = null

    private val _view = MutableStateFlow(ManagedView.of(device.snapshot(), null, null))

    /** Everything the core last published about the device, with this lease's refused call. */
    val view: StateFlow<ManagedView> = _view.asStateFlow()

    private val follower = scope.launch {
        changes.collect { moved -> if (id in moved) reread() }
    }

    /**
     * Read the core's snapshot again: after every forwarded call, on a
     * change notice, and when a page resubscribes. A revision the view
     * already shows is not rebuilt.
     */
    fun reread() {
        if (released.get()) return
        synchronized(lock) {
            val record = try {
                device.snapshot()
            } catch (error: IllegalStateException) {
                // Released and freed between the check and the read.
                return
            }
            val current = _view.value
            if (record.revision == current.record.revision && refusedCall == current.refusedCall) return
            _view.value = ManagedView.of(record, current, refusedCall)
            if (record.enteredDfu && !current.record.enteredDfu) onEnteredDfu()
        }
    }

    // --- Reads ----------------------------------------------------------

    fun loadCard(): Deferred<MobileManagementOutcome> = forward { it.loadCard() }

    fun refreshCard(): Deferred<MobileManagementOutcome> = forward { it.refreshCard() }

    fun loadCategory(category: UlcpManageCategory): Deferred<MobileManagementOutcome> = forward { it.loadCategory(category) }

    fun refreshCategory(category: UlcpManageCategory): Deferred<MobileManagementOutcome> = forward { it.refreshCategory(category) }

    // --- Drafts ---------------------------------------------------------

    /** A fresh draft from the current reading; null while the category has none. */
    fun draft(kind: MobileDraftKind): MobileManagementDraft? = guarded(null) { device.draft(kind) }

    /**
     * [draft] moved onto the current reading, keeping its edits; a fresh
     * one when there is none to move, or the move is refused.
     */
    fun rebaseOrBuild(kind: MobileDraftKind, draft: MobileManagementDraft?): MobileManagementDraft? {
        if (draft != null) {
            guarded(null) { device.rebase(draft) }?.let { return it }
        }
        return draft(kind) ?: draft
    }

    /** What the core makes of [draft]: what Apply would write, what cannot be applied, and what to ask first. */
    fun review(draft: MobileManagementDraft?): MobileDraftReviewRecord? = draft?.let { guarded(null) { device.review(it) } }

    /** Write what [draft] changed, and save. The core judges it against the device as the apply runs. */
    fun apply(draft: MobileManagementDraft): Deferred<MobileApplyOutcome> =
        forward(MobileApplyOutcome(answered = false, result = MobileApplyResult.Cancelled)) { it.apply(draft) }

    // --- Acting on the device -------------------------------------------

    fun setAlert(state: UlcpAlertState): Deferred<MobileManagementOutcome> = forward { it.setAlert(state) }

    fun resetCounters(): Deferred<MobileManagementOutcome> = forward { it.resetCounters() }

    fun enterDfu(mode: UlcpDfuMode): Deferred<MobileManagementOutcome> =
        forward { ending(AdminSessionEnd.Reason.Dfu) { it.enterDfu(mode) } }

    fun restart(): Deferred<MobileManagementOutcome> = forward { ending(AdminSessionEnd.Reason.Restarted) { it.restart() } }

    fun factoryReset(): Deferred<MobileManagementOutcome> =
        forward { ending(AdminSessionEnd.Reason.FactoryReset) { it.factoryReset() } }

    /** Set the device's clock from this phone's, now: live state, never part of Apply. */
    fun setClockNow(): Deferred<MobileManagementOutcome> = forward { it.setClockNow() }

    /** Ask the device to send an advertisement or a beacon now, to [reach]. */
    fun announce(kind: MobileAnnouncementKind, reach: MobileAnnouncementReach): Deferred<MobileManagementOutcome> =
        forward { it.announce(kind, reach) }

    // --- Bluetooth, Wi-Fi and the key tables -----------------------------

    /** Forget every phone paired with the device; it then opens a pairing window. */
    fun clearBluetoothPairings(): Deferred<MobileManagementOutcome> =
        forward { ending(AdminSessionEnd.Reason.PairingsCleared) { it.clearBluetoothPairings() } }

    /** Set the PIN that lifts the device's Limits on the device itself; empty removes it. Never kept or logged. */
    fun setLimitsPin(pin: String): Deferred<MobileManagementOutcome> = forward { it.setLimitsPin(pin) }

    /** Ask the device what networks it hears; the view's `heardNetworks` fills as it does. */
    fun scanNetworks(): Deferred<MobileManagementOutcome> = forward { it.scanNetworks() }

    /**
     * Store a network, turn the station on and join it. [offered] is what a
     * scan heard it offer, which names the next mode to try when the device
     * cannot use [security]. The credential is never kept or logged here.
     */
    fun joinNetwork(ssid: ByteArray, security: Int, hidden: Boolean, credential: ByteArray, offered: Int?): Deferred<MobileWifiOutcome> =
        forward(MobileWifiOutcome.Cancelled) {
            it.joinNetwork(ssid, security.toUByte(), hidden, credential, offered?.toUShort())
        }

    /** Replace a stored network; an empty [credential] under the stored mode keeps the stored one. */
    fun updateNetwork(ssid: ByteArray, security: Int, hidden: Boolean, autoJoin: Boolean, credential: ByteArray): Deferred<MobileWifiOutcome> =
        forward(MobileWifiOutcome.Cancelled) { it.updateNetwork(ssid, security.toUByte(), hidden, autoJoin, credential) }

    /** Join a network the device already knows, now. */
    fun joinKnownNetwork(ssid: ByteArray): Deferred<MobileManagementOutcome> = forward { it.joinKnownNetwork(ssid) }

    /** Leave the network the station is on. */
    fun disconnectNetwork(): Deferred<MobileManagementOutcome> = forward { it.disconnectNetwork() }

    /** Whether the device may pick a stored network by itself. */
    fun setAutoJoin(ssid: ByteArray, autoJoin: Boolean): Deferred<MobileManagementOutcome> = forward { it.setAutoJoin(ssid, autoJoin) }

    /** Forget a stored network and its password. */
    fun forgetNetwork(ssid: ByteArray): Deferred<MobileManagementOutcome> = forward { it.forgetNetwork(ssid) }

    /** Make one of the device's key tables exactly [desired], at once: no Apply. */
    fun setKeys(table: MobileKeyTable, desired: List<ByteArray>): Deferred<MobileManagementOutcome> = forward { it.setKeys(table, desired) }

    // --- Control --------------------------------------------------------

    /** The operator's Cancel: everything asked of the device and not yet finished, whichever page asked. */
    fun cancel() {
        guarded(Unit) { device.cancel() }
    }

    /** The status strip's close. */
    fun dismissProblem() {
        refusedCall = null
        guarded(Unit) { device.dismissProblem() }
        reread()
    }

    /**
     * This page is done with the device: the core relinquishes it once the
     * last handle goes, and the native handle is freed now. Idempotent.
     */
    fun release() {
        if (!released.compareAndSet(false, true)) return
        follower.cancel()
        synchronized(lock) {
            try {
                device.release()
            } finally {
                device.close()
            }
        }
        onReleased()
    }

    /** Run one call on the device, then read what it published. */
    private fun forward(call: suspend (MobileManagedDevice) -> MobileManagementOutcome): Deferred<MobileManagementOutcome> =
        forward(MobileManagementOutcome.Cancelled, call)

    private fun <T> forward(failed: T, call: suspend (MobileManagedDevice) -> T): Deferred<T> = scope.async {
        if (released.get()) return@async failed
        refusedCall = null
        val outcome = try {
            call(device)
        } catch (error: CancellationException) {
            throw error
        } catch (error: MobileAppException) {
            AppLog.w(TAG, "management call refused: ${error.javaClass.simpleName}")
            refusedCall = problem(error)
            failed
        } catch (error: IllegalStateException) {
            // The handle was freed under a call that had not started.
            failed
        }
        reread()
        outcome
    }

    /** [call] under [session]'s expectation of [reason]; only a `Done` answer confirms it. */
    private suspend fun ending(reason: AdminSessionEnd.Reason, call: suspend () -> MobileManagementOutcome): MobileManagementOutcome =
        session?.ending(reason, confirmed = { it == MobileManagementOutcome.Done }, block = call) ?: call()

    private inline fun <T> guarded(fallback: T, call: () -> T): T {
        if (released.get()) return fallback
        return try {
            call()
        } catch (error: MobileAppException) {
            AppLog.w(TAG, "management read refused: ${error.javaClass.simpleName}")
            fallback
        } catch (error: IllegalStateException) {
            fallback
        }
    }

    companion object {
        private const val TAG = "umsh.manage"

        /** A call the device object itself refused, as the status strip words it (iOS `problem(for:)`). */
        fun problem(error: MobileAppException): MobileManagementProblem = when (error) {
            is MobileAppException.Busy -> MobileManagementProblem.Busy
            is MobileAppException.Stopped -> MobileManagementProblem.Stopped
            is MobileAppException.InvalidRequest -> MobileManagementProblem.InvalidRequest
            is MobileAppException.NoOwner -> MobileManagementProblem.NoOwner
            is MobileAppException.NotRunning -> MobileManagementProblem.NotRunning
            is MobileAppException.NoRadio -> MobileManagementProblem.NoRadio
            else -> MobileManagementProblem.Other
        }
    }
}

/**
 * A managed device as the pages read it: the core's record, its readings
 * turned into maps by category and property, and the values the device
 * refused on the last apply. Rebuilt per published revision; a category
 * whose own revision did not move keeps its reading.
 */
class ManagedView private constructor(
    val record: MobileManagedDeviceRecord,
    val readings: Map<UlcpManageCategory, CategoryReading>,
    /** Values the device rejected on the last apply, by category and property. */
    val writeRefusals: Map<UlcpManageCategory, Map<UInt, MobileRefusal>>,
    /** A call the core refused outright, which no snapshot carries. */
    val refusedCall: MobileManagementProblem?,
) {
    val card get() = record.card
    val cardAsOfMs: Long? get() = record.cardAsOfMs
    val busy: Boolean get() = record.busy
    val enteredDfu: Boolean get() = record.enteredDfu
    val problem: MobileManagementProblem? get() = record.problem ?: refusedCall

    /** The node this device is the companion radio of. Null once the device is leaving UMSH, when what it last said no longer holds. */
    val companionHost: MobileCompanionHostRecord? get() = record.companionHost.takeUnless { enteredDfu }
    val locating: Boolean get() = record.alert == UlcpAlertState.LOCATE

    /** Whether the device says it restarts on command (`CAP_REBOOT`): DFU and a factory reset end in one too. */
    val supportsRestart: Boolean get() = record.card?.supportsReboot == true

    /** What [table] holds; null until the device has said. */
    fun keys(table: MobileKeyTable): List<MobileKeyEntryRecord>? =
        (if (table == MobileKeyTable.PEERS) record.peers else record.administrators)?.entries

    /** What one category covers on this device; empty when it has none of it. */
    fun properties(category: UlcpManageCategory): List<UInt> =
        record.categories.firstOrNull { it.category == category }?.propertyIds.orEmpty()

    companion object {
        fun of(record: MobileManagedDeviceRecord, previous: ManagedView?, refusedCall: MobileManagementProblem?): ManagedView {
            val earlier = previous?.readings.orEmpty()
            val readings = record.readings.associate { reading ->
                val kept = earlier[reading.category]?.takeIf { it.revision == reading.revision }
                reading.category to (kept ?: CategoryReading(reading))
            }
            val refusals = record.readings
                .filter { it.refusals.isNotEmpty() }
                .associate { reading -> reading.category to reading.refusals.associate { it.propertyId to it.refusal } }
            return ManagedView(record, readings, refusals, refusedCall)
        }
    }
}

/**
 * One category's reading as the pages look it up (iOS
 * `RemoteCategoryReading`): the core's record, with its lists as maps by
 * property. Everything here is the core's; this only changes its shape.
 */
class CategoryReading(val record: MobileCategoryReadingRecord) {
    /** What each property last came back as, verbatim. */
    val values: Map<UInt, ByteArray> = record.values.associate { it.propertyId to it.value }

    /** Each sample's own instant: a setting's echo does not redate an older reading. */
    val receivedAtMs: Map<UInt, Long> = record.values.associate { it.propertyId to it.receivedAtMs }

    private val states: Map<UInt, MobilePropertyState> = record.states.associate { it.propertyId to it.state }

    val properties get() = record.properties
    val revision: ULong get() = record.revision

    /** When the values shown were learned; null when nothing has been read. */
    val asOfMs: Long? get() = record.asOfMs

    /** Whether any of it came off the air this session, as opposed to out of the cache. */
    val isFresh: Boolean get() = record.isFresh

    /** The property's read state; not read for one the category does not cover. */
    fun state(property: UInt): MobilePropertyState = states[property] ?: MobilePropertyState.NotRead
}
