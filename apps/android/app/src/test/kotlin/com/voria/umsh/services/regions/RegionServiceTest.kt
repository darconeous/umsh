package com.voria.umsh.services.regions

import com.voria.umsh.core.MobileRegionException
import com.voria.umsh.core.MobileRegionPositionRecord
import java.io.ByteArrayInputStream
import java.io.File
import java.io.InputStream
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/** The region database through the real core (JNA), opened from the committed Bay Area fixture. */
class RegionServiceTest {
    @get:Rule val temp = TemporaryFolder()

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    @After
    fun tearDown() = scope.cancel()

    private val fixture = File(System.getProperty("umsh.repoDir")!!, "regions/tests/fixture/fixture.regiondb")

    private fun source(stamp: String?, bytes: () -> ByteArray) = object : RegionDatabaseSource {
        override fun stamp(): String? = stamp

        override fun open(): InputStream = ByteArrayInputStream(bytes())
    }

    private fun service(source: RegionDatabaseSource) =
        RegionService(RegionDatabaseCopy(source, File(temp.root, "regions")), scope)

    private suspend fun settled(service: RegionService): RegionState {
        service.load()
        return withTimeout(TIMEOUT_MS) { service.state.first { it !is RegionState.Loading } }
    }

    @Test
    fun theFixtureOpensAndProposesForABayAreaPoint() = runBlocking<Unit> {
        val service = service(source("fixture") { fixture.readBytes() })
        assertEquals(RegionState.Ready("fixture-1", 12), settled(service))
        service.load()

        val proposal = service.propose(
            MobileRegionPositionRecord(SFO.first, SFO.second, null, null),
            currentRegions = emptyList(),
            currentDefaultRegion = null,
        )
        val names = proposal.replace.regions
        println("SFO proposes $names, default ${proposal.replace.defaultRegion}")
        assertTrue("SFO proposes something: $names", names.isNotEmpty())
        assertTrue(proposal.replace.changesAnything)

        val lookup = service.lookup(SFO.first, SFO.second)
        assertTrue("SFO's lookup matches: ${lookup.matches.map { it.regionKey }}", lookup.matches.isNotEmpty())
        assertEquals("fixture-1", lookup.datasetVersion)

        val sources = service.sources()
        assertEquals(5, sources.size)
        assertEquals("Marine Regions EEZ and land union", sources[2].name)
        assertEquals("CC BY 4.0", sources[2].license)
    }

    @Test
    fun aBuildWithNoDatabaseSaysSo() = runBlocking<Unit> {
        val service = service(source(null) { error("nothing to read") })
        assertEquals(RegionState.Unavailable(RegionUnavailable.NoDatabase), settled(service))
        try {
            service.lookup(SFO.first, SFO.second)
            fail("a lookup with no database")
        } catch (_: MobileRegionException.DatabaseUnavailable) {
        }
    }

    @Test
    fun aFileThatIsNotADatabaseCannotOpen() = runBlocking<Unit> {
        val service = service(source("garbage") { ByteArray(8_192) { 0x5A } })
        assertEquals(RegionState.Unavailable(RegionUnavailable.CannotOpen), settled(service))
    }

    /** A failure nobody expected (here a `SecurityException` from the copy) still settles, and callers get the typed refusal. */
    @Test
    fun anUnexpectedFailureStillSettlesUnavailable() = runBlocking<Unit> {
        val service = service(source("denied") { throw SecurityException("no access") })
        assertEquals(RegionState.Unavailable(RegionUnavailable.CannotOpen), settled(service))
        try {
            service.sources()
            fail("sources with no database")
        } catch (_: MobileRegionException.DatabaseUnavailable) {
        }
    }

    @Test
    fun aPositionTooCoarseIsTheCoresRefusal()= runBlocking<Unit> {
        val service = service(source("fixture") { fixture.readBytes() })
        settled(service)
        try {
            service.propose(MobileRegionPositionRecord(SFO.first, SFO.second, null, 50_000.0), emptyList(), null)
            fail("a proposal from a 50 km fix")
        } catch (_: MobileRegionException.PositionTooCoarse) {
        }
    }

    private companion object {
        val SFO = 37.6189 to -122.3750
        const val TIMEOUT_MS = 10_000L
    }
}
