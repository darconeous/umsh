package com.voria.umsh.app

import com.voria.umsh.models.MapNode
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
 * The map's nodes over the real core and the staged air: the staged nodes
 * placed by their own identities, the staged radio's fix, and the pins
 * read in the same answer as the peers they join to (P4-D1).
 */
class AppRuntimeMapTest {
    @get:Rule val temp = TemporaryFolder()

    private lateinit var staged: StagedHost

    @After
    fun tearDown() = runBlocking { staged.close() }

    @Test
    fun stagedNodesAndTheRadiosFixAppear() = runBlocking<Unit> {
        staged = StagedHost(temp.newFolder())
        val runtime = staged.start()
        val state = staged.stateWhere { snapshot -> snapshot.mapNodes.count { !it.isReported } >= 7 }
        val pins = state.mapNodes
        // One snapshot: every pin's peer is one of the peers read with it.
        pins.mapNotNull { it.peer }.forEach { peer -> assertTrue(state.peers.any { it === peer }) }
        pins.mapNotNull { it.reportedBy }.forEach { reporter -> assertTrue(state.peers.any { it === reporter }) }
        // And the runtime publishes them.
        withTimeout(StagedHost.TIMEOUT) { runtime.mapNodes.first { it != null && it.map(MapNode::key).containsAll(pins.map(MapNode::key)) } }
        val names = pins.filter { !it.isReported }.mapNotNull { it.peer?.advertisedName }.toSet()
        assertTrue(names.containsAll(listOf("Maya Ortiz", "Tallac Ridge", "Dev Raman", "Glen Alpine Relay")))
        // The companion radio never places a pin of its own.
        assertTrue(pins.none { it.peer?.isCompanionRadio == true })
        // Keys are unique within the answer.
        assertEquals(pins.size, pins.map(MapNode::key).toSet().size)
        val maya = pins.first { it.peer?.advertisedName == "Maya Ortiz" }
        assertEquals(38.9042, maya.latitude, 0.001)
        assertNotNull(maya.cellMeters)
        assertNotNull(maya.heardAsOfMs)
        println("map pins: " + pins.joinToString { "${it.peer?.advertisedName ?: it.hint.text}${if (it.isReported) " (reported)" else ""}" })

        val fix = withTimeout(StagedHost.TIMEOUT) { runtime.radio.first { it?.position != null } }!!.position!!
        assertEquals(38.8985, fix.latitude, 0.001)
    }

    /** A conversations-only answer leaves the pins; a full one reads them again with the peers. */
    @Test
    fun pinsAreReadAgainWithThePeers() = runBlocking<Unit> {
        staged = StagedHost(temp.newFolder())
        val runtime = staged.start()
        val before = staged.stateWhere { it.mapNodes.isNotEmpty() }.mapNodes
        val revision = runtime.peersRevision.value
        runtime.reload(full = false).await()
        assertEquals(before.map { it.key }.toSet(), runtime.appState.value!!.mapNodes.map { it.key }.toSet())
        runtime.reload(full = true).await()
        withTimeout(StagedHost.TIMEOUT) { runtime.peersRevision.first { it > revision } }
        val after = runtime.appState.value!!
        assertEquals(before.map { it.key }.toSet(), after.mapNodes.map { it.key }.toSet())
        after.mapNodes.mapNotNull { it.peer }.forEach { peer -> assertTrue(after.peers.any { it === peer }) }
    }
}
