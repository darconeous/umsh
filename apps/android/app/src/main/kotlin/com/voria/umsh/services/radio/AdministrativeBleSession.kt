package com.voria.umsh.services.radio

import com.voria.umsh.core.MobileRadioDriver
import com.voria.umsh.core.MobileRadioPhase
import com.voria.umsh.core.MobileRadioProblem
import com.voria.umsh.core.MobileRadioStateRecord
import com.voria.umsh.core.MobileRadioTransportPhase
import com.voria.umsh.core.MobileRadioTransportStateRecord
import com.voria.umsh.core.RadioLink
import com.voria.umsh.services.mobilecore.AppLog
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch

/**
 * An administrative session to a device over Bluetooth LE, beside the
 * companion's link (§5, iOS `AdministrativeDeviceSession`'s transport
 * half): its own [BleRadioLink] over its own [GattPortFactory], and its own
 * `MobileRadioDriver.administrative`. Deliberately less than the
 * companion's [BleRadioConnection]: it persists nothing, never claims,
 * never turns the transmitter on, and never reconnects once ready.
 *
 * - [open] connects directly and bonds if the device is not bonded yet.
 *   A link lost before it is ready gets one more direct try (Android's
 *   first connect often ends 133), bonded or not, but none when nothing
 *   answered at the address (147): that is a connect attempt, not a
 *   recovery (P4-D28).
 * - The attach has [budgetMs] (P4-D29: 90 s from the handoff, the system's
 *   pairing dialog and a typed passkey included); past it, the attach
 *   faults `ConnectionIncomplete`. The driver's answer to [attached], or
 *   its publishing ATTACHED, cancels it.
 * - Nothing answering (147) means a pairing to make only for a device
 *   unbonded at the attempt: a bonded one is off or out of range.
 * - Once ready, every loss and every fault ends the session: [end] is
 *   [AdminSessionEnd.Failed], unless a command that takes the device away
 *   was confirmed ([ending], or the driver's own DFU entry and factory
 *   reset), which ends it [AdminSessionEnd.Ended].
 * - The phone's Bluetooth going off, or Nearby devices withdrawn, fails it.
 *
 * Everything runs on the session's one executor, as a companion
 * transport's does.
 */
class AdministrativeBleSession(
    address: String,
    /** What the scan called the device, until it names itself. */
    name: String?,
    private val ports: GattPortFactory,
    private val bluetooth: StateFlow<BluetoothStatus>,
    lazyInspection: Boolean,
    /** What is left of the attach budget at [open]. */
    private val budgetMs: Long = ATTACH_BUDGET_MS,
    /** The pre-ready retry's delay; tests shorten it. */
    private val retryDelayMs: Long = RETRY_DELAY_MS,
    releaseBinding: suspend () -> Unit = {},
    onClose: () -> Unit = {},
    /** Tests: the session's executor, to see it shut down. */
    executor: DriverExecutor = DriverExecutor("umsh-admin-ble"),
    /** Tests: a driver that will not start. */
    startDriver: (RadioLink, Boolean) -> MobileRadioDriver = MobileRadioDriver::administrative,
) : AdministeredDriverSession(address, executor, releaseBinding, onClose) {
    private val bridge = DriverLinkBridge(executor)

    /**
     * Throws `MobileRadioException` only when the system will not start the
     * driver's thread. No session exists then to be closed, so the executor
     * is shut down here.
     */
    override val driver: MobileRadioDriver = try {
        startDriver(bridge, lazyInspection)
    } catch (error: Throwable) {
        executor.shutdown()
        throw error
    }

    /** Tests: the link calls the driver makes, made directly. */
    internal val linkForTests: RadioLink get() = bridge

    private val link = BleRadioLink(executor, LinkEvents())

    private val watcher = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    // Executor-confined.
    private var deviceName: String? = name
    private var opened = false
    private var ready = false
    private var attachResolved = false
    private var losses = 0
    private var faultReported = false
    private var lastProblem: MobileRadioProblem? = null
    private var bondedAtOpen = false
    private var retryTicket = 0L
    private var status: BluetoothStatus = bluetooth.value

    private val calls = object : DriverLinkCalls {
        override fun send(frame: ByteArray, rawTransactionId: UByte?) = link.send(frame, rawTransactionId)

        override fun resetFraming() = link.resetFraming()

        // No reconnect, whatever the driver says: the session is over. A
        // fault of the driver's own (an administrative driver offers no
        // retry) publishes FAILED in the same round, carrying its problem,
        // and [stateChanged] ends the session with it.
        override fun invalidate(retry: Boolean) {
            if (lastProblem != null) {
                over(lastProblem)
                return
            }
            retryTicket += 1
            link.close()
        }

        // An administrative session persists nothing.
        override fun didAttach() = Unit

        override fun didReportName(name: String) {
            deviceName = name
        }

        override fun abandonBinding() {
            // The device is erasing itself; the link stays up so the command goes out.
            AppLog.i(TAG, "admin: the device is erasing itself")
            expect(AdminSessionEnd.Reason.FactoryReset)
        }

        override fun didEnterDfu() {
            AppLog.i(TAG, "admin: the device entered DFU")
            expect(AdminSessionEnd.Reason.Dfu)
            over(null)
        }
    }

    init {
        bridge.adopt(calls)
        adoptDriver(driver)
        executor.post { reportTransport(MobileRadioTransportPhase.IDLE) }
        watcher.launch { bluetooth.collect { status -> executor.post { bluetoothChanged(status) } } }
    }

    /**
     * Connect, bonding if need be, and start the budget. The transport
     * reports Connecting before this returns, so an [attached] that
     * follows waits for the attach rather than judging it over.
     */
    suspend fun open() {
        executor.run {
            if (opened || isClosed || end.value != null) return@run
            opened = true
            AppLog.i(TAG, "admin: connecting (budget ${budgetMs / 1000} s)")
            executor.schedule(budgetMs.coerceAtLeast(0)) {
                if (!attachResolved && end.value == null && !isClosed) {
                    AppLog.w(TAG, "admin: not attached within the budget")
                    fault(RadioTransportProblem.ConnectionIncomplete.problem)
                }
            }
            connect()
        }
    }

    override fun attachFinished() {
        attachResolved = true
    }

    override fun stateChanged(state: MobileRadioStateRecord) {
        // The driver failed the session: its problem is the end's.
        if (state.phase == MobileRadioPhase.FAILED && end.value == null) over(state.problem)
    }

    private fun connect() {
        if (!status.usable) {
            fault(status.problem ?: RadioTransportProblem.BluetoothUnavailable.problem)
            return
        }
        // A direct connect, never a background one: an unbonded device's
        // private address could never be resolved, and one bonded is near.
        link.open(
            { listener -> ports.open(listener).also { bondedAtOpen = it.bonded } },
            autoConnect = false,
            bond = true,
        )
    }

    private fun bluetoothChanged(now: BluetoothStatus) {
        status = now
        if (now.usable || !opened || end.value != null) return
        AppLog.w(TAG, "admin: Bluetooth went (${now.problem?.let(RadioDriverAdapter::describe)})")
        fault(now.problem ?: RadioTransportProblem.BluetoothUnavailable.problem)
    }

    /**
     * The link cannot go on: the session ends first, so whoever the
     * driver's failed attach wakes finds [end] set, and then the driver
     * hears of it, once.
     */
    private fun fault(problem: MobileRadioProblem) {
        if (end.value != null) return
        lastProblem = problem
        over(problem) {
            if (!faultReported) {
                faultReported = true
                AppLog.w(TAG, "admin: fault: ${RadioDriverAdapter.describe(problem)}")
                driver.linkFault(problem)
            }
        }
    }

    /**
     * Down for good: the link closes, the session ends, [tell] tells the
     * driver anything more, and the driver hears where the link rests.
     */
    private fun over(problem: MobileRadioProblem?, tell: () -> Unit = {}) {
        retryTicket += 1
        link.close()
        if (end.value != null) return
        terminal(problem)
        tell()
        val ended = end.value is AdminSessionEnd.Ended
        reportTransport(
            if (ended) MobileRadioTransportPhase.IDLE else MobileRadioTransportPhase.FAILED,
            problem.takeUnless { ended },
        )
    }

    private fun reportTransport(phase: MobileRadioTransportPhase, problem: MobileRadioProblem? = null) {
        if (isClosed) return
        driver.transportChanged(MobileRadioTransportStateRecord(phase, deviceName, address, problem))
    }

    override fun closeCarrier() {
        watcher.cancel()
        executor.post {
            retryTicket += 1
            link.close()
            reportTransport(MobileRadioTransportPhase.IDLE)
        }
    }

    private inner class LinkEvents : BleRadioLink.Sink {
        override fun phase(phase: MobileRadioTransportPhase) = reportTransport(phase)

        override fun ready() {
            ready = true
            AppLog.i(TAG, "admin: link ready")
            // The address is the device's: whatever answers there is it.
            driver.linkReady(true)
        }

        override fun received(frame: ByteArray) = driver.linkReceived(frame)

        override fun writesFailed(rawTransactionIds: List<UByte>, problem: MobileRadioProblem) {
            if (rawTransactionIds.isEmpty()) return
            driver.linkWritesFailed(ByteArray(rawTransactionIds.size) { rawTransactionIds[it].toByte() }, problem)
        }

        override fun fault(problem: MobileRadioProblem) = this@AdministrativeBleSession.fault(problem)

        // Declined, or left unanswered: asking again would raise the dialog again.
        override fun bondFailed() = fault(RadioTransportProblem.AttachmentRefused.problem)

        override fun lost(status: Int) {
            if (end.value != null) return
            if (ready || expectsEnd) {
                // Past ready, nothing reconnects: the session is over.
                AppLog.i(TAG, "admin: link lost (status $status)")
                if (expectsEnd) over(null) else fault(RadioTransportProblem.LinkLost.problem)
                return
            }
            losses += 1
            if (losses < TRIES && status != CONNECTION_TIMEOUT && this@AdministrativeBleSession.status.usable) {
                AppLog.i(TAG, "admin: link lost before ready (status $status); trying again")
                reportTransport(MobileRadioTransportPhase.CONNECTING)
                val ticket = ++retryTicket
                executor.schedule(retryDelayMs) {
                    if (ticket == retryTicket && end.value == null && !isClosed && !link.isOpen) connect()
                }
                return
            }
            AppLog.w(TAG, "admin: link lost before ready (status $status); giving up")
            // Nothing at an unbonded device's address is the pairing window
            // closed under the attempt (a new address); a bonded device's
            // address resolves, so there it is a device off or out of range,
            // and anything else is a connection that failed.
            fault(
                if (status == CONNECTION_TIMEOUT && !bondedAtOpen) {
                    RadioTransportProblem.NoRadioFound.problem
                } else {
                    RadioTransportProblem.ConnectionFailed.problem
                },
            )
        }
    }

    companion object {
        /** From the handoff to an attached device (P4-D29; iOS: 60 s). */
        const val ATTACH_BUDGET_MS = 90_000L

        /** The pre-ready retry waits this long, as the companion's first pairing does. */
        const val RETRY_DELAY_MS = 1_000L

        /** Direct connects before ready: the first and one more (P4-D28). */
        private const val TRIES = 2

        /** `GATT_CONNECTION_TIMEOUT` (0x93): nothing answered at the address. */
        private const val CONNECTION_TIMEOUT = 147
    }
}
