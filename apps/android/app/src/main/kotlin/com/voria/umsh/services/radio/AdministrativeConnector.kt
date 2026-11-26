package com.voria.umsh.services.radio

import android.os.SystemClock
import com.voria.umsh.core.MobileRadioException
import com.voria.umsh.services.mobilecore.AppLog
import java.io.IOException
import kotlin.coroutines.cancellation.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.withContext

/**
 * Opens an administrative session to a device the device scan found
 * (§5, the counterpart of [HostRadioConnector]), in two steps:
 *
 * 1. [associate]: Android's confirmation that the app may manage the
 *    device (its own one-device association), unless it is already
 *    associated. Declining changes nothing. An association made here is
 *    recorded as pending (P4-D10) until the attach settles.
 * 2. [attach], from the caller's scope: an [AdministrativeBleSession] over
 *    the scan's own `BluetoothDevice` (never through [ScannedDevices], so a
 *    companion bind cannot take it), bonding if need be, awaited until the
 *    device attaches, within the budget left from the handoff.
 *
 * An attach that fails, or is called off, releases what this attempt made
 * (the association, and on API 36+ its bond), and a pre-existing
 * association too when the device refused this phone's keys: what this
 * phone kept for it is dead. The companion's own device is never
 * administered over a second link, and one session is open at a time
 * ([AdministeredNow]).
 */
class AdministrativeConnector(
    private val associations: RadioAssociations,
    private val administered: AdministeredNow,
    /** The companion's Bluetooth addresses: the bound radio's, and the one the live core holds. */
    private val companions: suspend () -> Collection<String>,
    private val pending: PendingAdminAssociations,
    private val bluetooth: StateFlow<BluetoothStatus>,
    /** The port factory for the device the scan heard: [AndroidGattPort.factory] over its own `BluetoothDevice`. */
    private val ports: (HeardRadio) -> GattPortFactory,
    private val clock: () -> Long = SystemClock::elapsedRealtime,
    private val budgetMs: Long = AdministrativeBleSession.ATTACH_BUDGET_MS,
    /** The session's pre-ready retry delay; tests shorten it. */
    private val retryDelayMs: Long = AdministrativeBleSession.RETRY_DELAY_MS,
) {
    /** How asking to administer a device ended. */
    sealed interface Handoff {
        /**
         * Android's confirmation is behind it: [associationId] is the
         * device's association (null where the phone associates nothing),
         * [made] whether this attempt made it, [atMs] when, by [clock].
         */
        data class HandedOff(val radio: HeardRadio, val associationId: String?, val made: Boolean, val atMs: Long) : Handoff

        /** "Don't allow": nothing changed, and nothing is said. */
        data object Declined : Handoff

        data class Failed(val failure: AdminFailure) : Handoff
    }

    suspend fun associate(radio: HeardRadio, page: ConfirmationPage): Handoff {
        val address = radio.address
        if (companions().any { it.equals(address, ignoreCase = true) }) {
            AppLog.w(TAG, "admin: the companion's own device is not administered over a second link")
            return Handoff.Failed(AdminFailure.IsCompanion)
        }
        if (administered.address.value != null) return Handoff.Failed(AdminFailure.OperationInProgress)
        val known = associations.associationFor(address)
        if (known != null || !associations.available) {
            AppLog.i(TAG, "admin: ${if (known != null) "already associated" else "no association on this phone"}")
            return Handoff.HandedOff(radio, known, made = false, atMs = clock())
        }
        return when (val made = associations.associate(radio.device, page)) {
            is Association.Made -> {
                AppLog.i(TAG, "admin: associated")
                recording { pending.add(made.id) }
                Handoff.HandedOff(radio, made.id, made = true, atMs = clock())
            }
            Association.Declined -> Handoff.Declined
            Association.NoDevice -> Handoff.Failed(AdminFailure.PairingRequired)
            Association.Failed -> Handoff.Failed(AdminFailure.RadioNotFound)
        }
    }

    /**
     * Open the session and wait for the device to attach, [lazy] or fully.
     * Throws [AdminFailureException]; a cancellation lets the device go as
     * a failure does, and is rethrown.
     */
    suspend fun attach(handoff: Handoff.HandedOff, lazy: Boolean): AdministrativeBleSession {
        val radio = handoff.radio
        if (!administered.claim(radio.address)) {
            letGo(handoff, refused = false)
            throw AdminFailureException(AdminFailure.OperationInProgress)
        }
        val associationId = handoff.associationId
        val session = try {
            AdministrativeBleSession(
                address = radio.address,
                name = radio.advertisement.name,
                ports = ports(radio),
                bluetooth = bluetooth,
                lazyInspection = lazy,
                budgetMs = budgetMs - (clock() - handoff.atMs),
                retryDelayMs = retryDelayMs,
                releaseBinding = { associationId?.let { id -> withContext(Dispatchers.IO) { associations.release(id) } } },
                onClose = { administered.release(radio.address) },
            )
        } catch (error: MobileRadioException) {
            AppLog.e(TAG, "admin: driver not started: ${error.javaClass.simpleName}")
            administered.release(radio.address)
            letGo(handoff, refused = false)
            throw AdminFailureException(AdminFailure.RadioNotFound)
        }
        try {
            session.open()
            session.attached()
        } catch (error: Throwable) {
            // Whatever ended the attempt, nothing may outlive it: the link,
            // the driver, the claim and what this attempt made all go.
            when (error) {
                is CancellationException -> AppLog.i(TAG, "admin: called off before attaching; letting it go")
                is AdminFailureException -> Unit
                else -> AppLog.e(TAG, "admin: attach failed: ${error.javaClass.simpleName}")
            }
            withContext(NonCancellable) { abandon(session, handoff) }
            throw if (error is AdminFailureException || error is CancellationException) {
                error
            } else {
                AdminFailureException(AdminFailure.RadioNotFound)
            }
        }
        // Attached: the bond exists, and the association is the device's.
        if (handoff.made && associationId != null) recording { pending.settle(associationId) }
        AppLog.i(TAG, "admin: attached")
        return session
    }

    /**
     * Change the pending set (P4-D10). It only undoes what a process that
     * died mid-attempt left behind, so a store that cannot be written
     * weakens that and nothing else.
     */
    private suspend fun recording(change: suspend () -> Unit) {
        try {
            change()
        } catch (error: IOException) {
            AppLog.w(TAG, "admin: pending associations not recorded: ${error.javaClass.simpleName}")
        }
    }

    /** A handoff never attached (the flow left before it did): what it made goes, as a failed attach's does. */
    suspend fun release(handoff: Handoff.HandedOff) = letGo(handoff, refused = false)

    private suspend fun abandon(session: AdministrativeBleSession, handoff: Handoff.HandedOff) {
        val problem = (session.end.value as? AdminSessionEnd.Failed)?.problem
        val refused = problem?.let(RadioTransportProblem::of) == RadioTransportProblem.AttachmentRefused
        withContext(Dispatchers.IO) { session.close() }
        letGo(handoff, refused)
    }

    /** What this attempt made goes, and what the device's refused keys made dead. */
    private suspend fun letGo(handoff: Handoff.HandedOff, refused: Boolean) {
        val id = handoff.associationId ?: return
        if (handoff.made || refused) {
            AppLog.i(TAG, "admin: releasing the association${if (refused) " (keys refused)" else ""}")
            withContext(Dispatchers.IO) { associations.release(id) }
        }
        if (handoff.made) recording { pending.settle(id) }
    }

    private companion object {
        const val TAG = "umsh.radio"
    }
}
