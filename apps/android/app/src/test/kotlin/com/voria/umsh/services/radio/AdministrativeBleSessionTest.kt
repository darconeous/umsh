package com.voria.umsh.services.radio

import com.voria.umsh.core.MobileRadioPhase
import com.voria.umsh.core.MobileRadioException
import com.voria.umsh.core.MobileRadioProblem
import com.voria.umsh.core.UlcpPropertyPushKind
import com.voria.umsh.core.UlcpPropertyPushRecord
import com.voria.umsh.core.ulcpHdlcEncode
import com.voria.umsh.services.mobilecore.AppLog
import java.util.Collections
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * An administrative session over Bluetooth end to end, with no Android
 * Bluetooth (§5, P4c): the core's administrative driver through
 * [AdministrativeBleSession] and [BleRadioLink] to a real device session
 * behind [FakeRadioPeripheral]'s GATT surface.
 */
class AdministrativeBleSessionTest {
    @get:Rule val temp = TemporaryFolder()

    private lateinit var peripheral: FakeRadioPeripheral
    private val bluetooth = kotlinx.coroutines.flow.MutableStateFlow(BluetoothStatus.Ready)
    private val released = AtomicInteger()
    private val closed = AtomicInteger()
    private val sessions = mutableListOf<AdministrativeBleSession>()

    @Before
    fun setUp() {
        peripheral = FakeRadioPeripheral(temp.newFolder("device"))
    }

    @After
    fun tearDown() {
        sessions.forEach { it.close() }
        peripheral.close()
    }

    private fun session(lazy: Boolean = false, budgetMs: Long = 30_000) = AdministrativeBleSession(
        address = ADDRESS,
        name = "Heltec 9C1E",
        ports = peripheral,
        bluetooth = bluetooth,
        lazyInspection = lazy,
        budgetMs = budgetMs,
        retryDelayMs = RETRY_MS,
        releaseBinding = { released.incrementAndGet() },
        onClose = { closed.incrementAndGet() },
    ).also { sessions += it }

    private suspend fun attached(lazy: Boolean = false): AdministrativeBleSession = session(lazy).also {
        it.open()
        withTimeout(TIMEOUT) { it.attached() }
    }

    private suspend fun AdministrativeBleSession.ended(): AdminSessionEnd = withTimeout(TIMEOUT) { end.first { it != null }!! }

    private suspend fun AdministrativeBleSession.failure(): AdminFailure = try {
        open()
        withTimeout(TIMEOUT) { attached() }
        fail("attached")
        throw AssertionError()
    } catch (error: AdminFailureException) {
        error.failure
    }

    // region Attach

    /** A device in its pairing window bonds and attaches, fully read. */
    @Test
    fun aDeviceBondsAndAttaches() = runBlocking<Unit> {
        val session = attached()
        assertEquals(MobileRadioPhase.ATTACHED, session.device.value.phase)
        assertTrue(peripheral.bonded)
        assertEquals(1, peripheral.bondAttempts.get())
        assertEquals(1, peripheral.opened.get())
        assertNull(session.end.value)
    }

    @Test
    fun aDeviceAttachesLazily() = runBlocking<Unit> {
        val session = attached(lazy = true)
        assertTrue(session.device.value.isAttached)
    }

    /** One already bonded is not asked to bond again. */
    @Test
    fun aBondedDeviceIsNotBondedAgain() = runBlocking<Unit> {
        peripheral.bonded = true
        attached()
        assertEquals(0, peripheral.bondAttempts.get())
    }

    /** A declined pairing dialog is a pairing to make, and ends the attempt. */
    @Test
    fun aRefusedBondFailsAsAPairingRequired() = runBlocking<Unit> {
        peripheral.refuseBond = true
        val session = session()
        assertEquals(AdminFailure.PairingRequired, session.failure())
        val end = session.ended() as AdminSessionEnd.Failed
        assertEquals(RadioTransportProblem.AttachmentRefused, end.problem?.let(RadioTransportProblem::of))
    }

    /** A driver that will not start leaves no executor behind and is never counted open (D-7). */
    @Test
    fun aDriverThatWillNotStartReleasesItsExecutor() {
        val executor = DriverExecutor("umsh-admin-test")
        val before = AdministeredSessions.open.value
        try {
            AdministrativeBleSession(
                address = ADDRESS,
                name = "Heltec 9C1E",
                ports = peripheral,
                bluetooth = bluetooth,
                lazyInspection = true,
                executor = executor,
                startDriver = { _, _ -> throw MobileRadioException.RadioUnavailable() },
            )
            fail("the session was made")
        } catch (_: MobileRadioException.RadioUnavailable) {
            // As the connector sees it.
        }
        assertTrue(executor.isShutdown)
        assertEquals(before, AdministeredSessions.open.value)
        assertEquals(0, peripheral.opened.get())
    }

    // endregion

    // region Pre-ready retry (P4-D28)

    /** A first connect that ends 133 is tried once more, unbonded. */
    @Test
    fun aLossBeforeReadyIsTriedOnceMore() = runBlocking<Unit> {
        peripheral.unreachable = 133
        val session = session()
        session.open()
        withTimeout(TIMEOUT) { while (peripheral.opened.get() < 1) delay(5) }
        peripheral.unreachable = null
        withTimeout(TIMEOUT) { session.attached() }
        assertEquals(2, peripheral.opened.get())
        assertTrue(peripheral.bonded)
    }

    /** Bonded or not: a bonded device gets the same one retry. */
    @Test
    fun aBondedDeviceIsTriedOnceMoreToo() = runBlocking<Unit> {
        peripheral.bonded = true
        peripheral.unreachable = 133
        val session = session()
        assertEquals(AdminFailure.RadioNotFound, session.failure())
        assertEquals(2, peripheral.opened.get())
        val end = session.ended() as AdminSessionEnd.Failed
        assertEquals(RadioTransportProblem.ConnectionFailed, end.problem?.let(RadioTransportProblem::of))
    }

    /** Nothing at the address (147): the window closed, and another try would only wait as long. */
    @Test
    fun nothingAtTheAddressIsNotTriedAgain() = runBlocking<Unit> {
        peripheral.unreachable = 147
        val session = session()
        assertEquals(AdminFailure.PairingRequired, session.failure())
        delay(RETRY_MS * 4)
        assertEquals(1, peripheral.opened.get())
        val end = session.ended() as AdminSessionEnd.Failed
        assertEquals(RadioTransportProblem.NoRadioFound, end.problem?.let(RadioTransportProblem::of))
    }

    /** Nothing answering at a bonded device's address (147) is a device off or away, not a pairing to make. */
    @Test
    fun nothingAtABondedDevicesAddressIsNotAPairing() = runBlocking<Unit> {
        peripheral.bonded = true
        peripheral.unreachable = 147
        val session = session()
        assertEquals(AdminFailure.RadioNotFound, session.failure())
        assertEquals(1, peripheral.opened.get())
        val end = session.ended() as AdminSessionEnd.Failed
        assertEquals(RadioTransportProblem.ConnectionFailed, end.problem?.let(RadioTransportProblem::of))
    }

    // endregion

    // region Budget (P4-D29)

    /** An attach that overruns its budget (a pairing dialog left open) faults ConnectionIncomplete. */
    @Test
    fun theBudgetFaultsAnUnfinishedAttach() = runBlocking<Unit> {
        peripheral.holdBond = true
        val session = session(budgetMs = 300)
        assertEquals(AdminFailure.RadioNotFound, session.failure())
        val end = session.ended() as AdminSessionEnd.Failed
        assertEquals(RadioTransportProblem.ConnectionIncomplete, end.problem?.let(RadioTransportProblem::of))
        assertTrue("the link stays open", peripheral.ports.all { it.closed })
    }

    /** A resolved attach cancels the budget: the session outlives it. */
    @Test
    fun anAttachCancelsTheBudget() = runBlocking<Unit> {
        val session = session(budgetMs = 1_500)
        session.open()
        withTimeout(TIMEOUT) { session.attached() }
        delay(2_000)
        assertNull(session.end.value)
        assertTrue(session.device.value.isAttached)
    }

    // endregion

    // region After ready: nothing reconnects

    /** A drop after ready fails the session, and nothing reconnects. */
    @Test
    fun aDropAfterReadyIsTerminal() = runBlocking<Unit> {
        val session = attached()
        peripheral.drop()
        val end = session.ended() as AdminSessionEnd.Failed
        assertEquals(RadioTransportProblem.LinkLost, end.problem?.let(RadioTransportProblem::of))
        assertEquals(AdminFailure.RadioNotFound, end.failure)
        delay(RETRY_MS * 4)
        assertEquals(1, peripheral.opened.get())
        withTimeout(TIMEOUT) { session.device.first { it.phase == MobileRadioPhase.FAILED } }
        assertEquals(0, released.get())
    }

    /**
     * A fault the driver records itself (here a frame it could not read)
     * closes the link, offers no reconnect, and fails the session with the
     * driver's own problem, as the driver's state reports it.
     */
    @Test
    fun aFaultOfTheDriversOwnFailsWithItsProblem() = runBlocking<Unit> {
        val session = attached()
        session.driver.linkFault(MobileRadioProblem.InvalidFrame)
        val end = session.ended() as AdminSessionEnd.Failed
        assertEquals(MobileRadioProblem.InvalidFrame, end.problem)
        assertEquals(session.driver.state().problem, end.problem)
        assertEquals(AdminFailure.IncompatibleProtocol, end.failure)
        withTimeout(TIMEOUT) { session.device.first { it.phase == MobileRadioPhase.FAILED } }
        withTimeout(TIMEOUT) { while (!peripheral.ports.last().closed) delay(5) }
        delay(RETRY_MS * 4)
        assertEquals(1, peripheral.opened.get())
    }

    /** The phone's Bluetooth going off mid-attach fails the session as Bluetooth unavailable. */
    @Test
    fun bluetoothOffMidAttachFails() = runBlocking<Unit> {
        peripheral.holdBond = true
        val session = session()
        session.open()
        withTimeout(TIMEOUT) { session.device.first { it.phase == MobileRadioPhase.PAIRING } }
        bluetooth.value = BluetoothStatus(BluetoothStatus.Adapter.Off, nearbyGranted = true)
        try {
            withTimeout(TIMEOUT) { session.attached() }
            fail("attached")
        } catch (error: AdminFailureException) {
            assertEquals(AdminFailure.BluetoothUnavailable, error.failure)
        }
        assertEquals(AdminFailure.BluetoothUnavailable, (session.ended() as AdminSessionEnd.Failed).failure)
    }

    // endregion

    // region Ends

    /** DFU entry closes the link at once and ends the session quietly. */
    @Test
    fun dfuEntryEndsTheSession() = runBlocking<Unit> {
        val session = attached()
        session.linkForTests.didEnterDfu()
        assertEquals(AdminSessionEnd.Ended(AdminSessionEnd.Reason.Dfu), session.ended())
        withTimeout(TIMEOUT) { while (!peripheral.ports.last().closed) delay(5) }
        assertEquals(0, released.get())
    }

    /** A factory reset keeps the link until the device drops it, then ends and lets the binding go. */
    @Test
    fun aFactoryResetEndsAtTheLossAndReleasesTheBinding() = runBlocking<Unit> {
        val session = attached()
        session.linkForTests.abandonBinding()
        delay(200)
        assertNull("the link stays up so the command goes out", session.end.value)
        peripheral.drop()
        assertEquals(AdminSessionEnd.Ended(AdminSessionEnd.Reason.FactoryReset), session.ended())
        withTimeout(TIMEOUT) { while (released.get() == 0) delay(5) }
    }

    @Test
    fun aConfirmedRestartEndsTheSession() = expectedEnd(AdminSessionEnd.Reason.Restarted, releases = false)

    @Test
    fun turningTheDevicesBluetoothOffEndsTheSession() = expectedEnd(AdminSessionEnd.Reason.BluetoothOff, releases = false)

    @Test
    fun clearedPairingsEndTheSessionAndReleaseTheBinding() =
        expectedEnd(AdminSessionEnd.Reason.PairingsCleared, releases = true)

    private fun expectedEnd(reason: AdminSessionEnd.Reason, releases: Boolean) = runBlocking<Unit> {
        val session = attached()
        session.ending(reason) { Unit }
        peripheral.drop()
        assertEquals(AdminSessionEnd.Ended(reason), session.ended())
        if (releases) {
            withTimeout(TIMEOUT) { while (released.get() == 0) delay(5) }
        } else {
            delay(200)
            assertEquals(0, released.get())
        }
    }

    /** A command that throws withdraws its expectation: the next loss is a failure. */
    @Test
    fun aRefusedCommandLeavesTheNextLossAFailure() = runBlocking<Unit> {
        val session = attached()
        try {
            session.ending(AdminSessionEnd.Reason.Restarted) { throw IllegalStateException("refused") }
        } catch (_: IllegalStateException) {
        }
        peripheral.drop()
        assertTrue(session.ended() is AdminSessionEnd.Failed)
    }

    /** A command answered without confirmation withdraws its expectation too. */
    @Test
    fun anUnconfirmedCommandLeavesTheNextLossAFailure() = runBlocking<Unit> {
        val session = attached()
        session.ending(AdminSessionEnd.Reason.Restarted, confirmed = { it }) { false }
        peripheral.drop()
        assertTrue(session.ended() is AdminSessionEnd.Failed)
    }

    // endregion

    /** What the device pushes on its own reaches an open lease. */
    @Test
    fun pushesAreForwarded() = runBlocking<Unit> {
        val session = attached()
        val received: MutableList<UlcpPropertyPushRecord> = Collections.synchronizedList(mutableListOf())
        session.forwardPushes { pushes, _ -> received += pushes }
        // An unsolicited CMD_PROP_IS (TID 0) for PROP_BLE_ENABLED (4871): off.
        val push = byteArrayOf(0x80.toByte(), 0x06, 0x87.toByte(), 0x26, 0x00)
        peripheral.ports.last().fromDevice(ulcpHdlcEncode(push))
        withTimeout(TIMEOUT) { while (received.isEmpty()) delay(5) }
        val first = received.first()
        assertEquals(4871u, first.propertyId)
        assertEquals(UlcpPropertyPushKind.IS, first.kind)
        assertEquals(listOf<Byte>(0), first.value.toList())
    }

    /** Closing stops the driver and takes the link down, once. */
    @Test
    fun closeTakesTheLinkDown() = runBlocking<Unit> {
        val session = attached()
        session.close()
        session.close()
        withTimeout(TIMEOUT) { while (!peripheral.ports.last().closed) delay(5) }
        assertEquals(1, closed.get())
        assertNull(session.end.value)
    }

    /** No line the session logs names the device's Bluetooth address: Share diagnostics exports them. */
    @Test
    fun theSessionNeverLogsTheAddress() = runBlocking<Unit> {
        val lines = Collections.synchronizedList(mutableListOf<String>())
        val before = AppLog.sink
        AppLog.sink = AppLog.Sink { level, tag, message ->
            lines += "$tag $message"
            before.write(level, tag, message)
        }
        try {
            val session = attached()
            session.close()
            withTimeout(TIMEOUT) { while (!peripheral.ports.last().closed) delay(5) }
        } finally {
            AppLog.sink = before
        }
        assertTrue(lines.any { "admin: closing" in it })
        assertTrue(lines.filter { ADDRESS in it }.toString(), lines.none { ADDRESS in it })
    }

    private companion object {
        const val ADDRESS = "C0:FF:EE:00:00:09"
        const val TIMEOUT = 20_000L
        const val RETRY_MS = 50L
    }
}
