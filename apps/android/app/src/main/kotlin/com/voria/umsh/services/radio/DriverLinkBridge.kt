package com.voria.umsh.services.radio

import com.voria.umsh.core.RadioLink
import java.lang.ref.WeakReference

/** The link calls a driver makes, as a transport carries them out; always on its executor. */
interface DriverLinkCalls {
    fun send(frame: ByteArray, rawTransactionId: UByte?)

    fun resetFraming()

    fun invalidate(retry: Boolean)

    fun didAttach()

    fun didReportName(name: String)

    fun abandonBinding()

    fun didEnterDfu()
}

/**
 * Carries a driver's link calls onto [executor], in the order the driver
 * made them (iOS `DriverLinkBridge`). Holds its [target] weakly: the
 * driver holds this until it stops, and the transport holds the driver.
 * Calls made before the transport adopts it are dropped, as iOS drops them.
 */
class DriverLinkBridge(private val executor: DriverExecutor) : RadioLink {
    @Volatile
    private var target: WeakReference<DriverLinkCalls>? = null

    /** The transport is fully made: the driver's calls reach [calls] from now on. */
    fun adopt(calls: DriverLinkCalls) {
        target = WeakReference(calls)
    }

    private fun perform(body: DriverLinkCalls.() -> Unit) {
        executor.post { target?.get()?.body() }
    }

    override fun send(frame: ByteArray, rawTransactionId: UByte?) = perform { send(frame, rawTransactionId) }

    override fun resetFraming() = perform { resetFraming() }

    override fun invalidate(retry: Boolean) = perform { invalidate(retry) }

    override fun didAttach() = perform { didAttach() }

    override fun didReportName(name: String) = perform { didReportName(name) }

    override fun abandonBinding() = perform { abandonBinding() }

    override fun didEnterDfu() = perform { didEnterDfu() }
}
