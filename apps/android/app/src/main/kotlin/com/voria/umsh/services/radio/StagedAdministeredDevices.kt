package com.voria.umsh.services.radio

import com.voria.umsh.core.MobileStagedDeviceRecord
import com.voria.umsh.services.mobilecore.AppLog
import kotlin.coroutines.cancellation.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext

/**
 * The staged administered devices (debug builds): what device setup lists
 * while staging is on, in place of the Bluetooth scan, and their sessions.
 * A staged device runs as long as its driver, so closing the session ends
 * it; each attach starts a fresh copy.
 */
class StagedAdministeredDevices(
    private val air: StagingRadioConnection,
    private val administered: AdministeredNow,
) {
    /** The staged devices, the one that forwards first. */
    fun devices(): List<MobileStagedDeviceRecord> = try {
        air.administeredDevices()
    } catch (error: Exception) {
        AppLog.w(TAG, "staged devices unread: ${error.javaClass.simpleName}")
        emptyList()
    }

    /** Attach to [linkId], [lazy] or fully. Throws [AdminFailureException]; cancellation closes the session. */
    suspend fun attach(linkId: String, lazy: Boolean): AdministeredSession {
        if (!administered.claim(linkId)) throw AdminFailureException(AdminFailure.OperationInProgress)
        // Started whatever happens to the caller, so a driver made as the
        // attach is called off is stopped here rather than dropped running.
        val driver = try {
            withContext(NonCancellable + Dispatchers.IO) { air.administeredDevice(linkId, lazy) }
        } catch (error: Exception) {
            AppLog.w(TAG, "staged device not started: ${error.javaClass.simpleName}")
            administered.release(linkId)
            throw AdminFailureException(AdminFailure.RadioNotFound)
        }
        try {
            currentCoroutineContext().ensureActive()
        } catch (cancelled: CancellationException) {
            withContext(NonCancellable + Dispatchers.IO) { driver.stop() }
            administered.release(linkId)
            throw cancelled
        }
        val session = StagedAdministeredSession(linkId, driver, onClose = { administered.release(linkId) })
        try {
            session.attached()
            return session
        } catch (error: Throwable) {
            withContext(NonCancellable + Dispatchers.IO) { session.close() }
            throw error
        }
    }

    private companion object {
        const val TAG = "umsh.staging"
    }
}
