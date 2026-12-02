package com.voria.umsh.features.peers

import com.voria.umsh.core.nodeUriForAddress
import com.voria.umsh.core.publicIdentityBytes
import com.voria.umsh.models.NodeHint
import com.voria.umsh.models.Octets
import com.voria.umsh.models.PeerRole
import com.voria.umsh.models.PeerSummary
import org.junit.Assert.assertEquals
import org.junit.Test

/** Where Add peer's Scan code tile leads, over the core's own parsers (iOS `AddPeerScanRoute`). */
class AddPeerScanRouteTest {
    private val own = ImportFixtures.address(0x01)

    private fun peer(address: String, saved: Boolean, radio: Boolean = false) = PeerSummary(
        id = 1,
        address = address,
        hint = NodeHint(Octets(publicIdentityBytes(address).copyOf(3)), "hint"),
        alias = null,
        advertisedName = null,
        isCompanionRadio = radio,
        storedRole = PeerRole.Chat,
        advertised = null,
        advertisementAuthenticated = false,
        advertisementReceivedAtMs = null,
        lastHeardAtMs = null,
        isSaved = saved,
        isFavorite = false,
        isOnDeviceIdentity = false,
        notifyWhenHeard = false,
    )

    @Test
    fun aScanLeadsToEnterAddressThePageOrANotice() {
        val address = ImportFixtures.address(0x02)
        val link = nodeUriForAddress(address)
        fun route(text: String, stored: PeerSummary?) = AddPeerScanRoute.of(text, own, stored = { stored?.takeIf { s -> s.address == it } })

        assertEquals(AddPeerScanRoute.EnterAddress(link), route(link, null))
        assertEquals(AddPeerScanRoute.EnterAddress(link), route("  $link\n", null))
        assertEquals(AddPeerScanRoute.Page(address), route(link, peer(address, saved = true)))
        assertEquals(AddPeerScanRoute.Page(address), route(link, peer(address, saved = false, radio = true)))
        // Heard but not saved: previewed, so it can be saved.
        assertEquals(AddPeerScanRoute.EnterAddress(link), route(link, peer(address, saved = false)))
        assertEquals(AddPeerScanRoute.OwnCode, route(nodeUriForAddress(own), null))
    }

    @Test
    fun aGroupOrAnythingElseOpensEnterAddressToo() {
        fun route(text: String) = AddPeerScanRoute.of(text, own, stored = { null })
        assertEquals(AddPeerScanRoute.EnterAddress("umsh:gs:Public"), route("umsh:gs:Public"))
        // Enter address shows what is wrong with it.
        assertEquals(AddPeerScanRoute.EnterAddress("umsh:x:Mx4eTq8VbN3k"), route("umsh:x:Mx4eTq8VbN3k"))
    }
}
