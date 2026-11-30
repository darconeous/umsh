package com.voria.umsh.app

import com.voria.umsh.core.MobileApplyResult
import com.voria.umsh.core.MobileDraftKind
import com.voria.umsh.core.MobileIdentity
import com.voria.umsh.core.MobileManagementDraft
import com.voria.umsh.core.MobileManagementOutcome
import com.voria.umsh.core.MobileManagementProblem
import com.voria.umsh.core.UlcpDfuMode
import com.voria.umsh.core.UlcpManageCategory
import com.voria.umsh.features.remotemanagement.ManageTarget
import com.voria.umsh.features.remotemanagement.ManagedDeviceLease
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * Managing Tallac Ridge, the staged air's managed repeater, across the
 * mesh through the app's leases (§2.2), over the real core in real time.
 */
class AppRuntimeManageTest {
    @get:Rule val temp = TemporaryFolder()

    private lateinit var staged: StagedHost
    private val tallac by lazy { MobileIdentity.unlock(ByteArray(32) { 0x22 }).use { it.publicIdentity().canonicalAddress } }

    @After
    fun tearDown() = runBlocking { staged.close() }

    private suspend fun open(runtime: AppRuntime): ManagedDeviceLease = runtime.openManagement(ManageTarget.Peer(tallac)).await()

    /**
     * The card read on opening, a category refreshed, an edit applied,
     * Statistics' counters reset, and DFU refused, all on one lease; the
     * same device opened again comes from the cache and asks nothing.
     */
    @Test
    fun tallacRidgeIsManagedAcrossTheMesh() = runBlocking<Unit> {
        staged = StagedHost(temp.newFolder())
        val runtime = staged.start()
        val lease = open(runtime)
        assertEquals(MobileManagementOutcome.Done, withTimeout(BUDGET_MS) { lease.loadCard().await() })
        val card = lease.view.value.card
        assertNotNull("the card read on opening", card)
        assertTrue("the first read is fresh", lease.view.value.record.cardIsFresh)
        println("categories: ${lease.view.value.record.categories.map { "${it.category}:${it.propertyIds.size}" }}")
        assertTrue("restarts on command", lease.view.value.supportsRestart)

        assertEquals(MobileManagementOutcome.Done, withTimeout(BUDGET_MS) { lease.refreshCategory(UlcpManageCategory.IDENTITY).await() })
        val reading = lease.view.value.readings.getValue(UlcpManageCategory.IDENTITY)
        assertTrue(reading.isFresh)

        // An edit through the draft, as a category page makes it.
        val draft = lease.draft(MobileDraftKind.IDENTITY) as MobileManagementDraft.Identity
        val edited = MobileManagementDraft.Identity(draft.draft.copy(name = draft.draft.name.copy(text = "Ridge Camp")))
        assertTrue("the edit is something to apply", lease.review(edited)!!.hasEdits)
        val applied = withTimeout(BUDGET_MS) { lease.apply(edited).await() }
        assertTrue(applied.answered)
        assertEquals(MobileApplyResult.Applied, applied.result)
        assertEquals("Ridge Camp", lease.view.value.readings.getValue(UlcpManageCategory.IDENTITY).properties.deviceName)

        // Statistics' counters, read, reset, and read again as zero; duty cycle and uptime are not counters.
        assertEquals(MobileManagementOutcome.Done, withTimeout(BUDGET_MS) { lease.refreshCategory(UlcpManageCategory.STATISTICS).await() })
        val counted = lease.view.value.readings.getValue(UlcpManageCategory.STATISTICS)
        assertTrue("the counters can be reset", counted.record.canResetCounters)
        assertTrue("the repeater counted", (counted.properties.statForwarded ?: 0u) > 0u)
        assertEquals(MobileManagementOutcome.Done, withTimeout(BUDGET_MS) { lease.resetCounters().await() })
        withTimeout(BUDGET_MS) { lease.view.first { it.readings[UlcpManageCategory.STATISTICS]?.properties?.statForwarded == 0u && !it.busy } }
        assertNotNull(lease.view.value.readings.getValue(UlcpManageCategory.STATISTICS).properties.uptimeSeconds)

        // The soft device has no bootloader to enter.
        val dfu = withTimeout(BUDGET_MS) { lease.enterDfu(UlcpDfuMode.DEFAULT).await() }
        assertEquals(MobileManagementOutcome.Failed(MobileManagementProblem.DfuUnsupported), dfu)
        assertFalse(lease.view.value.enteredDfu)
        lease.release()

        // Opened again: from the cache, asking nothing.
        val again = open(runtime)
        assertEquals(MobileManagementOutcome.Done, withTimeout(BUDGET_MS) { again.loadCard().await() })
        assertNotNull(again.view.value.card)
        assertFalse("the card is the cache's", again.view.value.record.cardIsFresh)
        again.release()
        assertEquals(0, runtime.openManagementLeases.value)
    }

    /**
     * Made unreachable, a Refresh ends Unreachable in the strip; Cancel
     * while one waits ends it at once and clears the strip; reachable
     * again, a later Refresh works.
     */
    @Test
    fun anUnreachableDeviceSaysSoAndCancelEndsTheWait() = runBlocking<Unit> {
        staged = StagedHost(temp.newFolder())
        val runtime = staged.start()
        val lease = open(runtime)
        withTimeout(BUDGET_MS) { lease.loadCard().await() }

        staged.air.air.setRemoteDeviceReachable(false)
        val started = System.currentTimeMillis()
        val refused = withTimeout(UNREACHABLE_BUDGET_MS) { lease.refreshCard().await() }
        println("unreachable after ${System.currentTimeMillis() - started} ms: $refused")
        assertEquals(MobileManagementOutcome.Failed(MobileManagementProblem.Unreachable), refused)
        assertEquals(MobileManagementProblem.Unreachable, lease.view.value.problem)
        // The core takes the dismissal on its worker; the change notice brings it back.
        lease.dismissProblem()
        withTimeout(BUDGET_MS) { lease.view.first { it.problem == null } }

        val waiting = lease.refreshCard()
        withTimeout(BUDGET_MS) { lease.view.first { it.busy } }
        delay(CANCEL_AFTER_MS)
        val canceledAt = System.currentTimeMillis()
        lease.cancel()
        assertEquals(MobileManagementOutcome.Cancelled, withTimeout(BUDGET_MS) { waiting.await() })
        assertTrue("canceled at once", System.currentTimeMillis() - canceledAt < CANCEL_BUDGET_MS)
        val settled = withTimeout(BUDGET_MS) { lease.view.first { !it.busy } }
        assertNull("nothing in the strip", settled.problem)

        staged.air.air.setRemoteDeviceReachable(true)
        assertEquals(MobileManagementOutcome.Done, withTimeout(BUDGET_MS) { lease.refreshCard().await() })
        assertTrue(lease.view.value.record.cardIsFresh)
        lease.release()
    }

    /**
     * Two pages on one device share the core's engine: an answer one asked
     * for reaches the other's view through the change notices, with
     * nothing collecting it. Each release frees its own handle.
     */
    @Test
    fun anAnswerReachesEveryLeaseOnTheDevice() = runBlocking<Unit> {
        staged = StagedHost(temp.newFolder())
        val runtime = staged.start()
        val asking = open(runtime)
        val other = open(runtime)
        assertEquals(2, runtime.openManagementLeases.value)
        assertEquals("one engine", asking.id, other.id)
        assertNull(other.view.value.card)

        withTimeout(BUDGET_MS) { asking.loadCard().await() }
        withTimeout(BUDGET_MS) { while (other.view.value.card == null) delay(POLL_MS) }
        assertEquals(asking.view.value.card?.deviceName, other.view.value.card?.deviceName)
        assertEquals(asking.view.value.record.revision, other.view.value.record.revision)

        asking.release()
        asking.release()
        assertEquals("released once", 1, runtime.openManagementLeases.value)
        // The other lease still follows the device.
        withTimeout(BUDGET_MS) { other.refreshCategory(UlcpManageCategory.POWER).await() }
        assertNotNull(other.view.value.readings[UlcpManageCategory.POWER])
        other.release()
        assertEquals(0, runtime.openManagementLeases.value)
        // A released lease forwards nothing.
        assertEquals(MobileManagementOutcome.Cancelled, other.refreshCard().await())
    }

    /** The companion over its own link: refused for a radio other than the one held. */
    @Test
    fun aRadioTargetNamesTheRadioHeld() = runBlocking<Unit> {
        staged = StagedHost(temp.newFolder())
        val runtime = staged.start()
        val linkId = runtime.radio.value?.linkId
        assertNotNull(linkId)
        // The host's record of what it handed the core, which a restored page goes by.
        assertEquals(HeldRadio.Held(linkId), runtime.heldRadio.value)
        val lease = runtime.openManagement(ManageTarget.Radio(linkId!!)).await()
        assertEquals(MobileManagementOutcome.Done, withTimeout(BUDGET_MS) { lease.loadCard().await() })
        assertNotNull(lease.view.value.card)
        println("radio card asOf=${lease.view.value.cardAsOfMs} fresh=${lease.view.value.record.cardIsFresh} link=${lease.view.value.record.link}")
        println("radio categories: ${lease.view.value.record.categories.map { "${it.category}:${it.propertyIds.size}" }}; restarts: ${lease.view.value.supportsRestart}")
        assertFalse("the staged radio does not restart on command", lease.view.value.supportsRestart)

        lease.release()
        try {
            runtime.openManagement(ManageTarget.Radio("another")).await()
            throw AssertionError("a lease on a radio not held")
        } catch (_: com.voria.umsh.core.MobileAppException.NoRadio) {
        }
        assertEquals(0, runtime.openManagementLeases.value)
    }

    /**
     * D-5: the Radio page builds its draft as each reading's revision
     * arrives, the first before any. A draft that exists before Radio's
     * reading would draw its unread values (a transmit power of 0).
     */
    @Test
    fun theCompanionsRadioDraftWaitsForItsReading() = runBlocking<Unit> {
        staged = StagedHost(temp.newFolder())
        val runtime = staged.start()
        val lease = runtime.openManagement(ManageTarget.Radio(runtime.radio.value!!.linkId!!)).await()
        val before = lease.draft(MobileDraftKind.RADIO)
        println("radio draft before any read: $before")
        assertEquals(MobileManagementOutcome.Done, withTimeout(BUDGET_MS) { lease.loadCard().await() })
        val afterCard = lease.draft(MobileDraftKind.RADIO)
        println("radio draft after the card: $afterCard; reading ${lease.view.value.readings[UlcpManageCategory.RADIO]?.revision}")
        assertEquals(MobileManagementOutcome.Done, withTimeout(BUDGET_MS) { lease.loadCategory(UlcpManageCategory.RADIO).await() })
        val read = lease.draft(MobileDraftKind.RADIO) as MobileManagementDraft.Radio
        println("radio draft after its read: tx ${read.draft.transmitPowerDbm}")
        assertNull("no draft before Radio's reading", before)
        assertNull("no draft from the card alone", afterCard)
        lease.release()
    }

    private companion object {
        const val BUDGET_MS = 30_000L

        /** The MAC's retry budget across the staged mesh, with room. */
        const val UNREACHABLE_BUDGET_MS = 120_000L
        const val CANCEL_AFTER_MS = 300L
        const val CANCEL_BUDGET_MS = 5_000L
        const val POLL_MS = 25L
    }
}
