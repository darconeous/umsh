package com.voria.umsh.features.peers.nodepicker

import com.voria.umsh.core.nodeUriForAddress
import com.voria.umsh.features.conversations.JvmCollation
import com.voria.umsh.features.conversations.ListFixtures
import com.voria.umsh.features.peers.ImportFixtures
import com.voria.umsh.features.peers.PeerFilter
import com.voria.umsh.features.peers.PeerSort
import com.voria.umsh.models.PeerRole
import com.voria.umsh.models.PeerSummary
import com.voria.umsh.models.isUnknown
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** What a node picker lists for each search, filter and order, over the core's own address parser. */
class NodePickerListingTest {
    private val pat = node(1, "Pat", heard = 10, favorite = true)
    private val carson = node(2, "carson pass", role = PeerRole.Repeater, heard = 30)
    private val alex = node(3, "Alex", heard = 20)
    private val echo = node(4, "Echo Lakes", saved = false)
    private val stranger = node(5, saved = false)
    private val peers = listOf(pat, carson, alex, echo, stranger)

    private fun node(
        seed: Int,
        alias: String? = null,
        role: PeerRole = PeerRole.Chat,
        heard: Long? = null,
        saved: Boolean = true,
        favorite: Boolean = false,
        companion: Boolean = false,
    ): PeerSummary = ListFixtures.peer(
        hint = "n$seed",
        alias = alias,
        address = ImportFixtures.address(seed),
        saved = saved,
        favorite = favorite,
        companion = companion,
        role = role,
    ).copy(lastHeardAtMs = heard, likelyRepeater = role == PeerRole.Repeater)

    private fun listing(
        query: String = "",
        filter: PeerFilter? = null,
        sort: PeerSort = PeerSort.Alphabetical,
        excluded: Set<String> = emptySet(),
        peers: List<PeerSummary> = this.peers,
    ) = NodePickerListing.of(peers, excluded, NodePickerArrangement(query, filter, sort), ListFixtures.names, JvmCollation())

    @Test
    fun withoutASearchOnlySavedNodesAreListedByName() {
        val shown = listing()
        assertEquals(listOf(pat), shown.favorites)
        assertEquals(listOf(alex, carson), shown.saved)
        assertTrue(shown.discovered.isEmpty())
        assertNull(shown.unrecorded)
    }

    /** The phone's own radio is listed though nobody saved it. */
    @Test
    fun theCompanionRadioIsListed() {
        val radio = node(6, saved = false, companion = true)
        assertEquals(listOf(radio), listing(peers = listOf(radio, stranger)).saved)
    }

    @Test
    fun recentlyHeardPutsTheLatestFirstAndNeverHeardLast() {
        assertEquals(listOf(carson, alex), listing(sort = PeerSort.RecentlyHeard).saved)
        val b = node(7, "B")
        val a = node(8, "A")
        val c = node(9, "C", heard = 1)
        assertEquals(listOf(c, a, b), listing(sort = PeerSort.RecentlyHeard, peers = listOf(b, a, c)).saved)
    }

    /** A search reaches every recorded node, and favorites are then among the saved. */
    @Test
    fun aSearchReachesNodesThatAreNotSaved() {
        val shown = listing("a")
        assertTrue(shown.favorites.isEmpty())
        assertTrue(shown.saved.containsAll(listOf(pat, alex, carson)))
        assertEquals(listOf(echo), listing("echo").discovered)
        assertEquals(listing().saved, listing("   ").saved)
        assertEquals(listing().favorites, listing("   ").favorites)
    }

    @Test
    fun filtersGoByWhatANodeSaysItIs() {
        assertEquals(listOf(carson), listing(filter = PeerFilter.Repeaters).saved)
        val people = listing(filter = PeerFilter.People)
        assertEquals(listOf(pat, alex), people.favorites + people.saved)

        fun admits(filter: PeerFilter, peer: PeerSummary) = NodePickerListing.admits(filter, peer)
        // Saved by address, and never heard to say.
        assertTrue(admits(PeerFilter.People, node(6, role = PeerRole.Unknown)))
        assertFalse(admits(PeerFilter.People, node(6, role = PeerRole.Unknown, saved = false)))
        // The phone's own radio may never have said either.
        assertFalse(admits(PeerFilter.People, node(6, role = PeerRole.Unknown, companion = true)))
        assertTrue(admits(PeerFilter.Sensors, node(6, role = PeerRole.Sensor)))
        assertTrue(admits(PeerFilter.Sensors, node(6, role = PeerRole.Tracker)))
        assertFalse(admits(PeerFilter.Sensors, node(6)))
    }

    @Test
    fun anEmptyListSaysWhetherTheFilterEmptiedIt() {
        assertTrue(listing(filter = PeerFilter.Sensors).isEmpty)
        assertTrue(listing(filter = PeerFilter.Sensors).hiddenByFilter)
        assertTrue(listing("carson", PeerFilter.People).hiddenByFilter)
        assertTrue(listing("zzz", PeerFilter.People).isEmpty)
        assertFalse(listing("zzz", PeerFilter.People).hiddenByFilter)
        assertFalse(listing().hiddenByFilter)
    }

    /** A whole address, key or link names one node, whatever the filter. */
    @Test
    fun aWholeAddressNamesOneNode() {
        listOf(carson.address, ImportFixtures.hex(carson.address), " ${nodeUriForAddress(carson.address)}\n").forEach { text ->
            val shown = listing(text, PeerFilter.People)
            assertEquals(text, listOf(carson), shown.saved)
            assertNull(shown.unrecorded)
        }
        assertEquals(listOf(echo), listing(echo.address).discovered)
    }

    @Test
    fun anAddressNobodyHasHeardOfIsANewNode() {
        val address = ImportFixtures.address(9)
        val shown = listing(address, PeerFilter.People)
        assertTrue(shown.saved.isEmpty() && shown.discovered.isEmpty())
        val new = shown.unrecorded!!
        assertEquals(address, new.address)
        assertFalse(new.isSaved)
        assertTrue(new.isUnknown)
        assertFalse(shown.isEmpty)
        // Not yet a whole address.
        assertNull(listing(address.dropLast(1)).unrecorded)
    }

    /** A signed link's name is the node's own; one whose signature fails is nobody's. */
    @Test
    fun aNewNodeTakesTheNameItsLinkProves() {
        val signed = ImportFixtures.signedLink(9, "Marmot")
        val named = listing(signed.link).unrecorded!!
        assertEquals("Marmot", named.advertisedName)
        assertFalse(named.isUnknown)

        val forged = signed.bundle.copyOf().also { it[it.lastIndex] = (it.last() + 1).toByte() }
        val link = com.voria.umsh.core.nodeUriWithIdentity(signed.address, forged)
        assertNull(listing(link).unrecorded!!.advertisedName)
    }

    @Test
    fun excludedNodesAreNeverOffered() {
        assertEquals(listOf(carson), listing(excluded = setOf(alex.address)).saved)
        listOf(alex.address, ImportFixtures.address(9)).forEach { assertTrue(listing(it, excluded = setOf(it)).isEmpty) }
        assertTrue(listing("alex", excluded = setOf(alex.address)).isEmpty)
    }
}
