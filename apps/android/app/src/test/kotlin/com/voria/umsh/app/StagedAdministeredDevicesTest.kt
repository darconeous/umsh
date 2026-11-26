package com.voria.umsh.app

import com.voria.umsh.core.MobileRadioPhase
import com.voria.umsh.services.radio.AdminFailure
import com.voria.umsh.services.radio.AdminFailureException
import com.voria.umsh.services.radio.AdministeredNow
import com.voria.umsh.services.radio.StagedAdministeredDevices
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * The staged administered devices, over the real core and the staged air
 * (P4c): what device setup lists while staging is on, attached lazily and
 * fully as a Bluetooth device would be, one session at a time.
 */
class StagedAdministeredDevicesTest {
    @get:Rule val temp = TemporaryFolder()

    private lateinit var staged: StagedHost
    private val administered = AdministeredNow()

    @After
    fun tearDown() = runBlocking { staged.close() }

    @Test
    fun theStagedDevicesAttachFullyAndLazily() = runBlocking<Unit> {
        staged = StagedHost(temp.newFolder())
        staged.start()
        val devices = StagedAdministeredDevices(staged.air, administered)
        val listed = devices.devices()
        println("staged devices: ${listed.map { "${it.name} (${it.linkId})" }}")
        assertTrue("two staged devices", listed.size >= 2)

        val first = listed.first()
        val full = withTimeout(StagedHost.TIMEOUT) { devices.attach(first.linkId, lazy = false) }
        assertEquals(MobileRadioPhase.ATTACHED, full.device.value.phase)
        assertEquals(first.linkId, full.address)
        assertTrue(administered.holds(first.linkId))
        // One session at a time.
        try {
            devices.attach(listed[1].linkId, lazy = true)
            fail("a second session opened")
        } catch (error: AdminFailureException) {
            assertEquals(AdminFailure.OperationInProgress, error.failure)
        }
        full.close()
        assertNull(administered.address.value)
        assertNull("closing is not an end", full.end.value)

        val lazy = withTimeout(StagedHost.TIMEOUT) { devices.attach(listed[1].linkId, lazy = true) }
        assertTrue(lazy.device.value.isAttached)
        lazy.close()
        assertNull(administered.address.value)
    }

    @Test
    fun anUnknownDeviceIsNotFound() = runBlocking<Unit> {
        staged = StagedHost(temp.newFolder())
        staged.start()
        val devices = StagedAdministeredDevices(staged.air, administered)
        try {
            devices.attach("no-such-device", lazy = true)
            fail("attached")
        } catch (error: AdminFailureException) {
            assertEquals(AdminFailure.RadioNotFound, error.failure)
        }
        assertNull(administered.address.value)
    }
}
