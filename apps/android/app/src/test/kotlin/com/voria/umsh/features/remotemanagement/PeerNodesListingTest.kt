package com.voria.umsh.features.remotemanagement

import com.voria.umsh.core.MobileKeyEntryRecord
import com.voria.umsh.core.publicIdentityBytes
import com.voria.umsh.features.conversations.JvmCollation
import com.voria.umsh.features.conversations.ListFixtures
import com.voria.umsh.features.peers.ImportFixtures
import com.voria.umsh.models.DisplayNames
import com.voria.umsh.models.isUnknown
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** How the keys a device holds become the rows of Peer nodes. */
class PeerNodesListingTest {
    private fun entry(seed: Int, phone: Boolean = false, removable: Boolean = true) =
        MobileKeyEntryRecord(key = publicIdentityBytes(ImportFixtures.address(seed)), isThisPhone = phone, removable = removable)

    private fun node(seed: Int, name: String, saved: Boolean = true) =
        ListFixtures.peer("n$seed", alias = name, address = ImportFixtures.address(seed), saved = saved)

    private fun listing(entries: List<MobileKeyEntryRecord>, vararg known: com.voria.umsh.models.PeerSummary) =
        PeerNodesListing.of(entries, known.toList(), ListFixtures.names, JvmCollation())

    @Test
    fun nodesAreByNameWithStrangersLastAndThisPhoneApart() {
        val junk = MobileKeyEntryRecord(key = byteArrayOf(1, 2), isThisPhone = false, removable = true)
        val listing = listing(
            listOf(junk, entry(9), entry(1), entry(5, phone = true, removable = false), entry(2), entry(3, removable = false)),
            node(1, "Pat"),
            node(2, "Echo Lakes", saved = false),
            node(3, "alex"),
            node(4, "Not listed"),
        )
        assertEquals(listOf("alex", "Echo Lakes", "Pat", null, null), listing.rows.map { it.peer?.let(DisplayNames::given) })
        assertEquals(listOf(false, true, true, true, true), listing.rows.map { it.removable })
        assertEquals(listOf(true, false, true, false, null), listing.rows.map { it.peer?.isSaved })
        val stranger = listing.rows[3]
        assertEquals(ImportFixtures.address(9), stranger.peer?.address)
        assertTrue(stranger.peer!!.isUnknown)
        assertArrayEquals(byteArrayOf(1, 2), listing.rows[4].key)
        assertEquals(false, listing.phone?.removable)
    }

    /** The count covers what the device holds, readable or not; a picker is told of every node among them. */
    @Test
    fun theCountIsWhatTheDeviceHolds() {
        val listing = listing(listOf(entry(1), entry(5, phone = true), MobileKeyEntryRecord(byteArrayOf(1), false, true)))
        assertEquals(3, listing.count)
        assertEquals(setOf(ImportFixtures.address(1), ImportFixtures.address(5)), listing.addresses)
        assertNull(listing(listOf(entry(1))).phone)
        assertEquals(0, listing(emptyList()).count)
    }
}
