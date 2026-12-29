package com.voria.umsh.services.radio

import com.voria.umsh.core.MobileRadioDriver
import com.voria.umsh.core.MobileRadioDriverListener
import com.voria.umsh.core.MobileRadioException
import com.voria.umsh.core.MobileRadioPhase
import com.voria.umsh.core.MobileRadioProblem
import com.voria.umsh.core.MobileRadioStateRecord
import com.voria.umsh.core.UlcpChargeState
import com.voria.umsh.core.UlcpHostOwnership
import com.voria.umsh.core.UlcpPropertyPushRecord
import com.voria.umsh.services.mobilecore.AppLog
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

/**
 * What an administrative session knows of the device it is configuring
 * (iOS `AdministeredDeviceSnapshot`). Deliberately not a [RadioSnapshot]:
 * that is the phone's own radio, a long-lived binding; this is a
 * foreground session that reads a configuration and writes one back.
 * Holds no byte arrays, so equal states compare equal.
 */
data class AdministeredDevice(
    val phase: MobileRadioPhase,
    /** The device's own name once it reports one, the transport's until then. */
    val name: String?,
    val linkId: String?,
    /** Whose device it is: informational only, never acted on (no host takeover UI). */
    val host: UlcpHostOwnership,
    /** The device's own key, as uppercase hex; null before it is read, or on a device with none. */
    val deviceKeyHex: String?,
    /** A reading from this session only: a cached one carries no time here. */
    val batteryPercent: Int?,
    val batteryMillivolts: Int?,
    val charge: UlcpChargeState?,
    val position: RadioFix?,
    val problem: MobileRadioProblem?,
) {
    val isAttached: Boolean get() = phase == MobileRadioPhase.ATTACHED

    companion object {
        val Idle = AdministeredDevice(
            MobileRadioPhase.IDLE, null, null, UlcpHostOwnership.UNKNOWN, null, null, null, null, null, null,
        )

        fun from(record: MobileRadioStateRecord): AdministeredDevice {
            val battery = record.battery.takeUnless { record.batteryCached }
            return AdministeredDevice(
                phase = record.phase,
                name = record.name,
                linkId = record.linkId,
                host = record.host,
                deviceKeyHex = record.deviceKey?.let(::hex),
                batteryPercent = battery?.percentage?.toInt(),
                batteryMillivolts = battery?.voltageMv?.toInt(),
                charge = battery?.chargeState,
                position = record.position?.let(RadioFix::from),
                problem = record.problem,
            )
        }
    }
}

/**
 * How an administrative session came to its end. Only [Failed] is a
 * failure to tell anyone about; an [Ended] session did what was asked of
 * it, and its device has gone on to do it.
 */
sealed interface AdminSessionEnd {
    data class Ended(val reason: Reason) : AdminSessionEnd

    /** The link failed: [problem] as the transport reported it, worded through [AdminFailure]. */
    data class Failed(val problem: MobileRadioProblem?) : AdminSessionEnd {
        val failure: AdminFailure get() = AdminFailure.of(problem)
    }

    enum class Reason {
        /** The device confirmed DFU entry, and is leaving UMSH. */
        Dfu,

        /** The device erased itself; its association and bond are let go. */
        FactoryReset,

        /** The device confirmed a restart. */
        Restarted,

        /** An applied change turned the device's Bluetooth off. */
        BluetoothOff,

        /** The device cleared its pairings over this link; its association and bond are let go. */
        PairingsCleared,
    }
}

/** Takes the properties a device pushed on its own: an open management lease's `receive_pushes`. */
fun interface AdministeredPushes {
    fun receive(pushes: List<UlcpPropertyPushRecord>, dropped: ULong)
}

/**
 * A device this phone administers but does not tether to, over a driver
 * of its own (`MobileRadioDriver.administrative`, or a staged device's):
 * never claimed, never transmitting, never reconnected. A drop is terminal
 * and the user retries; that is the whole recovery model.
 */
interface AdministeredSession : AutoCloseable {
    /** The transport's identifier for the device: its Bluetooth address, or a staged device's link ID. */
    val address: String

    val driver: MobileRadioDriver

    /** The device as the driver last published it. */
    val device: StateFlow<AdministeredDevice>

    /** Null while the session runs; set once, when it ends. */
    val end: StateFlow<AdminSessionEnd?>

    /**
     * The device attached: fully read, or (lazily) ready to be read. Throws
     * [AdminFailureException] when the device cannot be reached, refuses
     * the protocol, or the attach overruns its budget.
     */
    suspend fun attached(): AdministeredDevice

    /**
     * Run [block], a command whose success takes the device away (a
     * confirmed restart, an applied change that turns its Bluetooth off,
     * cleared pairings over this link): the loss that follows ends the
     * session [AdminSessionEnd.Ended] with [reason], not failed. Set before
     * [block] runs, so a loss that outruns its answer counts too; withdrawn
     * if [block] throws, or answers with what [confirmed] says is not a
     * confirmation.
     */
    suspend fun <T> ending(reason: AdminSessionEnd.Reason, confirmed: (T) -> Boolean = { true }, block: suspend () -> T): T

    /** Where the device's pushes go; null drops them. One lease at a time. */
    fun forwardPushes(receiver: AdministeredPushes?)

    /** Final: the link closes and the driver stops. Blocks briefly; never on the main thread. */
    override fun close()
}

/**
 * The part of an administered session every carrier shares: the driver's
 * updates drained on its executor into [device], pushes forwarded, and the
 * session's one end. Subclasses report where the session ends.
 */
abstract class AdministeredDriverSession(
    final override val address: String,
    protected val executor: DriverExecutor,
    /** Lets go of what Android holds for the device: after a factory reset or cleared pairings. */
    private val releaseBinding: suspend () -> Unit,
    /** Runs once, as [close] finishes. */
    private val onClose: () -> Unit,
) : AdministeredSession {
    private val _device = MutableStateFlow(AdministeredDevice.Idle)
    final override val device: StateFlow<AdministeredDevice> = _device.asStateFlow()

    private val _end = MutableStateFlow<AdminSessionEnd?>(null)
    final override val end: StateFlow<AdminSessionEnd?> = _end.asStateFlow()

    /** The end a command under way expects of the next loss. */
    private val expected = AtomicReference<AdminSessionEnd.Reason?>(null)

    @Volatile
    private var pushes: AdministeredPushes? = null

    private val closed = AtomicBoolean(false)

    // Executor-confined: whether the drain has delivered an ATTACHED state.
    private var drainedAttached = false

    /** Lets the binding go off the executor, never waited for. */
    protected val background = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    /** Whether the session has been closed. */
    protected val isClosed: Boolean get() = closed.get()

    /**
     * Make [driver] this session's: its updates drain on the executor from
     * now on. Called once, from the subclass's `init` once the driver
     * exists, so a driver that never started is never counted open.
     */
    protected fun adoptDriver(driver: MobileRadioDriver) {
        AdministeredSessions.opened()
        driver.setListener(
            object : MobileRadioDriverListener {
                override fun onUpdatePending() {
                    executor.post(::drain)
                }
            },
        )
    }

    private fun drain() {
        if (isClosed) return
        val update = try {
            driver.pollUpdate()
        } catch (error: Exception) {
            AppLog.w(TAG, "admin: update unread: ${error.javaClass.simpleName}")
            return
        }
        update.state?.let { state ->
            _device.value = AdministeredDevice.from(state)
            if (state.phase == MobileRadioPhase.ATTACHED && !drainedAttached) {
                drainedAttached = true
                attachFinished()
            }
            stateChanged(state)
        }
        if (update.pushedProperties.isNotEmpty() || update.pushedPropertiesDropped > 0u) {
            pushes?.receive(update.pushedProperties, update.pushedPropertiesDropped)
        }
    }

    /** The driver published [state]; on the executor. */
    protected open fun stateChanged(state: MobileRadioStateRecord) = Unit

    override suspend fun attached(): AdministeredDevice {
        val state = try {
            driver.attached()
        } catch (error: MobileRadioException) {
            val failure = AdminFailure.of(error)
            AppLog.w(TAG, "admin: not attached: $failure")
            throw AdminFailureException(failure)
        }
        // The answer and the drain of what the driver published come on
        // different threads, so the session is settled on the executor, in
        // order with its drain: one that ended in the meantime (the budget
        // ran out, the link went) did not attach.
        var settled: AdministeredDevice? = null
        var ended: AdminSessionEnd? = null
        executor.run {
            ended = end.value
            if (ended != null || isClosed) return@run
            attachFinished()
            // A drained state is newer than the answer's; until one comes, the answer is the latest.
            if (!drainedAttached) _device.value = AdministeredDevice.from(state)
            settled = _device.value
        }
        settled?.let { return it }
        val failure = (ended as? AdminSessionEnd.Failed)?.failure ?: AdminFailure.RadioNotFound
        AppLog.w(TAG, "admin: ended as it attached: $failure")
        throw AdminFailureException(failure)
    }

    /** The attach resolved: the driver answered, or published ATTACHED. On the executor. */
    protected open fun attachFinished() = Unit

    override suspend fun <T> ending(reason: AdminSessionEnd.Reason, confirmed: (T) -> Boolean, block: suspend () -> T): T {
        expect(reason)
        val answer = try {
            block()
        } catch (error: Throwable) {
            expected.compareAndSet(reason, null)
            throw error
        }
        if (!confirmed(answer)) expected.compareAndSet(reason, null)
        return answer
    }

    /** The next loss ends the session with [reason]. */
    protected fun expect(reason: AdminSessionEnd.Reason) {
        expected.set(reason)
    }

    protected val expectsEnd: Boolean get() = expected.get() != null

    override fun forwardPushes(receiver: AdministeredPushes?) {
        pushes = receiver
    }

    /** The session went, with [problem] if it failed: ended as expected, or failed. On the executor. */
    protected fun terminal(problem: MobileRadioProblem?) {
        val reason = expected.get()
        finish(if (reason != null) AdminSessionEnd.Ended(reason) else AdminSessionEnd.Failed(problem))
    }

    /** The session's end, once; what an erased or unpaired device leaves goes with it. */
    protected fun finish(end: AdminSessionEnd) {
        if (!_end.compareAndSet(null, end)) return
        AppLog.i(TAG, "admin: session over: ${describe(end)}")
        val reason = (end as? AdminSessionEnd.Ended)?.reason
        if (reason == AdminSessionEnd.Reason.FactoryReset || reason == AdminSessionEnd.Reason.PairingsCleared) {
            background.launch {
                try {
                    releaseBinding()
                } catch (error: Exception) {
                    AppLog.w(TAG, "admin: binding not released: ${error.javaClass.simpleName}")
                }
            }
        }
    }

    /** The carrier's own teardown, before the driver stops. */
    protected abstract fun closeCarrier()

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        // Never the address: a Bluetooth one is the device's, and Share diagnostics exports these lines.
        AppLog.i(TAG, "admin: closing")
        closeCarrier()
        pushes = null
        runCatching { driver.clearListener() }
        driver.stop()
        executor.post(executor::shutdown)
        AdministeredSessions.closed()
        onClose()
    }

    protected companion object {
        const val TAG = "umsh.radio"

        fun describe(end: AdminSessionEnd): String = when (end) {
            is AdminSessionEnd.Ended -> "ended (${end.reason})"
            is AdminSessionEnd.Failed -> "failed (${end.problem?.let(RadioDriverAdapter::describe)})"
        }
    }
}

/**
 * How many administrative sessions are made and not yet closed, each
 * holding a driver, process-wide: device setup's teardown brings it back
 * to where it was, and the tests hold it to that.
 */
object AdministeredSessions {
    private val count = MutableStateFlow(0)

    val open: StateFlow<Int> = count.asStateFlow()

    internal fun opened() = count.update { it + 1 }

    internal fun closed() = count.update { it - 1 }
}

/**
 * A staged administered device (debug builds): the staging air runs its
 * link, and this session adopts its driver exactly as a Bluetooth one, so
 * snapshots, management and setup go as over Bluetooth. The air never
 * calls a link back, so the end is read from the driver's state: an
 * attached device that falls back ends the session.
 */
class StagedAdministeredSession(
    address: String,
    override val driver: MobileRadioDriver,
    onClose: () -> Unit = {},
) : AdministeredDriverSession(address, DriverExecutor("umsh-admin-staged"), releaseBinding = {}, onClose = onClose) {
    private var wasAttached = false

    init {
        adoptDriver(driver)
    }

    override fun stateChanged(state: MobileRadioStateRecord) {
        if (state.phase == MobileRadioPhase.ATTACHED) {
            wasAttached = true
            return
        }
        if (!wasAttached) {
            if (state.phase == MobileRadioPhase.FAILED) terminal(state.problem)
            return
        }
        when (state.phase) {
            MobileRadioPhase.FAILED, MobileRadioPhase.IDLE, MobileRadioPhase.UNAVAILABLE -> terminal(state.problem)
            else -> Unit
        }
    }

    override fun closeCarrier() = Unit
}
