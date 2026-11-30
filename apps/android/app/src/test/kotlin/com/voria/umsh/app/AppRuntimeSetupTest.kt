package com.voria.umsh.app

import com.voria.umsh.core.MobileManagementOutcome
import com.voria.umsh.core.MobileSetupGoal
import com.voria.umsh.core.MobileSetupRefusal
import com.voria.umsh.core.MobileSetupResult
import com.voria.umsh.core.MobileSetupSection
import com.voria.umsh.core.inspectPublicIdentityBytes
import com.voria.umsh.features.devicesetup.SetupDevice
import com.voria.umsh.features.remotemanagement.ManageTarget
import com.voria.umsh.features.remotemanagement.ValueFormats
import com.voria.umsh.services.radio.AdministeredNow
import com.voria.umsh.services.radio.AdministeredSession
import com.voria.umsh.services.radio.AdministeredSessions
import com.voria.umsh.services.radio.StagedAdministeredDevices
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * Device setup's runtime half (§2.2) over the staged administered devices
 * and the real core: each goal set up as over Bluetooth, the refusal of a
 * device that cannot serve its goal, Save to Peers, Manage device over the
 * same driver, and every driver stopped once its session closes.
 */
class AppRuntimeSetupTest {
    @get:Rule val temp = TemporaryFolder()

    private lateinit var staged: StagedHost
    private val administered = AdministeredNow()

    @After
    fun tearDown() = runBlocking { staged.close() }

    private suspend fun attach(name: String): AdministeredSession {
        val devices = StagedAdministeredDevices(staged.air, administered)
        val device = devices.devices().first { it.name == name }
        return withTimeout(StagedHost.TIMEOUT) { devices.attach(device.linkId, lazy = false) }
    }

    private fun addressOf(session: AdministeredSession): String =
        inspectPublicIdentityBytes(ValueFormats.octets(session.device.value.deviceKeyHex!!.lowercase())).canonicalAddress

    /**
     * Ralston Peak as a repeater: the repeater's sections, Set up applied
     * and read back, saved to Peers under the role it advertises, then
     * Manage device over the same session; closing stops the driver.
     */
    @Test
    fun aRepeaterIsSetUpSavedAndManaged() = runBlocking<Unit> {
        staged = StagedHost(temp.newFolder())
        val runtime = staged.start()
        val before = AdministeredSessions.open.value
        val session = attach(RALSTON)
        assertEquals(before + 1, AdministeredSessions.open.value)
        val phone = runtime.phoneNodeKey()
        val setup = runtime.setUpDevice(session.driver, MobileSetupGoal.REPEATER, runtime.setupCompanion(), phone)
        val record = setup.snapshot()
        println("repeater sections: ${record.sections}, notes ${record.notes}, profile ${record.profile}")
        assertNull("the repeater goal takes a device that forwards", record.refusal)
        assertTrue(MobileSetupSection.FORWARDING in record.sections)
        assertTrue(MobileSetupSection.ADMINISTRATORS in record.sections)
        val draft = requireNotNull(setup.draft())
        val renamed = draft.copy(name = draft.name.copy(text = "Echo Summit"))
        val review = requireNotNull(setup.review(renamed))
        assertTrue("this phone administers a repeater unless turned off", review.phoneAdministers)
        assertTrue(review.canApply)
        val outcome = withTimeout(BUDGET_MS) { setup.apply(renamed) }
        println("repeater apply: ${outcome.result}")
        assertTrue(outcome.result is MobileSetupResult.Configured)

        val address = addressOf(session)
        runtime.saveAdministeredDevice(address, "Echo Summit", setup.snapshot().advertisedRole?.toInt()).await()
        staged.stateWhere { state -> state.peers.any { it.address == address && it.isSaved } }

        // Manage device over the same driver: the setup's engine, shared.
        val device = SetupDevice(session, phone)
        assertEquals(address, device.address)
        runtime.holdSetupDevice(device)
        val lease = runtime.openManagement(ManageTarget.Setup).await()
        assertEquals(MobileManagementOutcome.Done, withTimeout(BUDGET_MS) { lease.loadCard().await() })
        assertEquals("Echo Summit", lease.view.value.card?.deviceName)
        lease.release()

        setup.release()
        setup.close()
        runtime.releaseSetupDevice(device)
        assertNull(runtime.setupDevice.value)
        session.close()
        assertEquals("the driver is stopped", before, AdministeredSessions.open.value)
        assertNull(administered.address.value)
    }

    /** Fallen Leaf as a tracker: no forwarding, regions or administrators, and it applies. */
    @Test
    fun aTrackerHasNoForwardingOrAdministrators() = runBlocking<Unit> {
        staged = StagedHost(temp.newFolder())
        val runtime = staged.start()
        val session = attach(FALLEN_LEAF)
        val setup = runtime.setUpDevice(session.driver, MobileSetupGoal.TRACKER, runtime.setupCompanion(), runtime.phoneNodeKey())
        val record = setup.snapshot()
        println("tracker sections: ${record.sections}, notes ${record.notes}")
        assertNull(record.refusal)
        assertFalse(MobileSetupSection.FORWARDING in record.sections)
        assertFalse(MobileSetupSection.ADMINISTRATORS in record.sections)
        assertTrue(MobileSetupSection.POSITIONING in record.sections)
        val draft = requireNotNull(setup.draft())
        val outcome = withTimeout(BUDGET_MS) { setup.apply(draft) }
        println("tracker apply: ${outcome.result}")
        assertTrue(outcome.result is MobileSetupResult.Configured)
        setup.release()
        setup.close()
        session.close()
    }

    /** Fallen Leaf cannot forward, so the repeater goal refuses it with no draft. */
    @Test
    fun aNonForwardingDeviceIsRefusedAsARepeater() = runBlocking<Unit> {
        staged = StagedHost(temp.newFolder())
        val runtime = staged.start()
        val before = AdministeredSessions.open.value
        val session = attach(FALLEN_LEAF)
        val setup = runtime.setUpDevice(session.driver, MobileSetupGoal.REPEATER, runtime.setupCompanion(), runtime.phoneNodeKey())
        assertEquals(MobileSetupRefusal.CANNOT_FORWARD, setup.snapshot().refusal)
        assertNull(setup.draft())
        setup.release()
        setup.close()
        session.close()
        assertEquals(before, AdministeredSessions.open.value)
    }

    private companion object {
        const val RALSTON = "Ralston Peak"
        const val FALLEN_LEAF = "Fallen Leaf"
        const val BUDGET_MS = 30_000L
    }
}
