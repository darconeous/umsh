package com.voria.umsh.app

import com.voria.umsh.core.MobileIdentity
import com.voria.umsh.core.UlcpGnssSettingsRecord
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * What P4a hands the screens to come, over the real core and the staged
 * air: the radio's own fix, and the managed-device fan-out.
 */
class RadioPositionHostTest {
    @get:Rule val temp = TemporaryFolder()

    private lateinit var staged: StagedHost

    @After
    fun tearDown() = runBlocking { staged.close() }

    /**
     * The staged radio's receiver is on at attach: its fix reaches the
     * snapshot. Switched off, the fix it last read stays until
     * [AppCoreHost.refreshRadioPosition] asks again, which proves the ask
     * reached the radio.
     */
    @Test
    fun theStagedRadiosFixReachesTheSnapshotAndARefreshReadsItAgain() = runBlocking<Unit> {
        staged = StagedHost(temp.newFolder())
        val runtime = staged.start()
        val fix = withTimeout(StagedHost.TIMEOUT) { runtime.radio.first { it?.position != null } }!!.position!!
        println("staged radio at ${fix.latitude}, ${fix.longitude}, cell ${fix.cellMeters} m, ${fix.fix}, ±${fix.accuracyMeters} m")
        assertTrue(fix.latitude in -90.0..90.0 && fix.longitude in -180.0..180.0)
        assertNotNull(fix.cellMeters)
        val provisioning = runtime.radio.value!!.provisioning!!
        assertTrue("the staged radio has a receiver", provisioning.supportsGnss)
        assertTrue("it lists its capabilities", provisioning.capabilities.isNotEmpty())
        assertNotNull("it says which ULCP it speaks", provisioning.protocolVersion)

        staged.air.air.radio().use { driver ->
            driver.configurePositioning(
                UlcpGnssSettingsRecord(enabled = false, identUpdate = false, identPrecision = 4u, timeTrust = false),
                tzRule = "UTC0",
                time24h = true,
            )
        }
        assertEquals("switching the receiver off reads no position", fix, runtime.radio.value!!.position)

        staged.host.refreshRadioPosition().join()
        withTimeout(StagedHost.TIMEOUT) { runtime.radio.first { it != null && it.position == null } }
    }

    /** A managed device's snapshot moving reaches `managedChanges`, even for a collector that subscribes after it. */
    @Test
    fun aManagedDevicesChangeIsPublished() = runBlocking<Unit> {
        staged = StagedHost(temp.newFolder())
        val runtime = staged.start()
        val tallac = MobileIdentity.unlock(ByteArray(32) { 0x22 }).use { it.publicIdentity().canonicalAddress }
        val device = runtime.core.manageDevice(tallac, false)
        try {
            withTimeout(StagedHost.TIMEOUT) { device.loadCard() }
            // Subscribed only now, after the change: nothing is lost to a late or slow collector.
            val changes = withTimeout(StagedHost.TIMEOUT) { runtime.managedChanges.first { device.id() in it } }
            assertTrue(device.id() in changes)
        } finally {
            device.release()
            device.close()
        }
    }

    /** This phone's node key is its public key, as the core reads it for the owner. */
    @Test
    fun thePhonesNodeKeyIsItsOwn() = runBlocking<Unit> {
        staged = StagedHost(temp.newFolder())
        val runtime = staged.start()
        val key = runtime.phoneNodeKey()
        assertEquals(32, key.size)
        assertEquals(runtime.ownerAddress, com.voria.umsh.core.inspectPublicIdentityBytes(key).canonicalAddress)
    }
}
