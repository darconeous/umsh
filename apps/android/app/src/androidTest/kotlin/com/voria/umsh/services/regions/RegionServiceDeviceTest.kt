package com.voria.umsh.services.regions

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.voria.umsh.app.EraseMode
import com.voria.umsh.app.EraseOutcome
import com.voria.umsh.app.FreshHostRule
import com.voria.umsh.app.HostState
import com.voria.umsh.app.TestUmshApplication
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * The bundled fixture, copied out of the test APK and opened through the
 * core's SQLite on a real device image; and the copy outliving everything
 * that clears this phone's own data.
 */
@RunWith(AndroidJUnit4::class)
class RegionServiceDeviceTest {
    @get:Rule val fresh = FreshHostRule()

    private val application: TestUmshApplication
        get() = InstrumentationRegistry.getInstrumentation().targetContext.applicationContext as TestUmshApplication

    @Test
    fun theFixtureOpensAndPlacesAPoint() = runBlocking<Unit> {
        val regions = application.regions
        regions.load()
        val ready = withTimeout(TIMEOUT) { regions.state.first { it !is RegionState.Loading } }
        assertTrue("$ready", ready is RegionState.Ready)
        assertSfoPlaced(regions)
    }

    /** Erase, Start over and a test's own discard remove this phone's data, never the region copy. */
    @Test
    fun clearingThisPhonesDataLeavesTheRegionCopyOpen() = runBlocking<Unit> {
        val regions = application.regions
        regions.load()
        withTimeout(TIMEOUT) { regions.state.first { it is RegionState.Ready } }

        fresh.host.ensureRuntime(staging = false)
        withTimeout(TIMEOUT) { fresh.host.state.first { it is HostState.Ready } }
        assertEquals(EraseOutcome.Done, fresh.host.erase(EraseMode.IdentityOnly, thenMint = true).await())
        assertSfoPlaced(regions)

        fresh.host.ensureRuntime(staging = false)
        withTimeout(TIMEOUT) { fresh.host.state.first { it is HostState.Ready } }
        assertEquals(EraseOutcome.Done, fresh.host.erase(EraseMode.Everything, thenMint = false, announce = false).await())
        assertSfoPlaced(regions)

        application.reset()
        assertSfoPlaced(regions)
        assertTrue(regions.state.value is RegionState.Ready)
        val copy = java.io.File(application.noBackupFilesDir, "regions/world.regiondb")
        assertTrue("the copy is still on disk", copy.isFile)
    }

    private suspend fun assertSfoPlaced(regions: RegionService) {
        val lookup = regions.lookup(SFO_LATITUDE, SFO_LONGITUDE)
        assertTrue("SFO is placed in the fixture", lookup.matches.isNotEmpty())
    }

    private companion object {
        const val TIMEOUT = 30_000L
        const val SFO_LATITUDE = 37.6189
        const val SFO_LONGITUDE = -122.3750
    }
}
