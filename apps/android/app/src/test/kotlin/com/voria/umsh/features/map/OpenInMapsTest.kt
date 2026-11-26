package com.voria.umsh.features.map

import com.voria.umsh.designsystem.CoordinateText
import com.voria.umsh.features.peers.cardPin
import com.voria.umsh.models.MapNode
import com.voria.umsh.models.Octets
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Test

/** Open in maps app's `geo:` link, Copy coordinates' pair, and the pin Show on map names (`map.svg` 4). */
class OpenInMapsTest {
    @Test
    fun theLinkCarriesTheCellsDecimalsAndALabeledPin() {
        // A 38 m cell supports four decimals; the point whatever the locale.
        assertEquals(
            "geo:44.0521,-123.0868?q=44.0521,-123.0868(Ridge%20Medic)",
            OpenInMaps.geoUri(44.05213, -123.08681, 38.0, "Ridge Medic"),
        )
        // No size known: five decimals. No label: a bare pin.
        assertEquals("geo:44.05213,-123.08681?q=44.05213,-123.08681", OpenInMaps.geoUri(44.05213, -123.08681, null, null))
        // A city-sized cell: what it supports, and nothing invented.
        assertEquals("geo:44.05,-123.09?q=44.05,-123.09", OpenInMaps.geoUri(44.05213, -123.08681, 5_000.0, " "))
    }

    @Test
    fun theLabelIsEncodedAndLosesTheTitlesIsolates() {
        assertEquals(
            "geo:1.00000,2.00000?q=1.00000,2.00000(Repeater%20hint%208C*%20%28north%29)",
            OpenInMaps.geoUri(1.0, 2.0, null, "Repeater hint ⁨8C*⁩ (north)"),
        )
    }

    @Test
    fun copiedCoordinatesUseTheSameDigits() {
        assertEquals("44.0521, -123.0868", CoordinateText.pair(44.05213, -123.08681, 38.0))
        assertEquals("-0.5, 179.9", CoordinateText.pair(-0.51, 179.94, 20_000.0))
    }

    @Test
    fun showOnMapFindsAPinByItsKeyByTheNodesAddressOrByItsHint() {
        val repeater = MapFixtures.peer("Spencer Butte")
        val maya = MapFixtures.peer("Maya")
        val placed = MapFixtures.own(maya)
        val report = MapFixtures.reported(repeater, hint = byteArrayOf(0x8C.toByte(), 0x2A))
        // A known node a repeater placed: its report carries the node's own hint and peer.
        val dev = MapFixtures.peer("Dev")
        val devReport = MapFixtures.reported(repeater, hint = dev.hint.octets.toByteArray()).copy(peer = dev)
        val nodes = listOf(placed, report, devReport)

        assertSame(placed, MapNodes.find(nodes, MapNode.ownKey(maya.address)))
        assertSame(report, MapNodes.find(nodes, MapNode.reportedKey(Octets(byteArrayOf(0x8C.toByte(), 0x2A)))))
        // Dev never placed itself: its own key finds the report.
        assertSame(devReport, MapNodes.find(nodes, MapNode.ownKey(dev.address)))
        assertNull(MapNodes.find(nodes, MapNode.ownKey("nobody")))
        assertNull(MapNodes.find(nodes, MapNode.reportedKey(Octets(byteArrayOf(1, 1)))))
    }

    @Test
    fun thePeerCardDrawsANodesOwnPinAndNoneForTheRadio() {
        val maya = MapFixtures.peer("Maya")
        val radio = MapFixtures.peer("Radio").copy(isCompanionRadio = true)
        val dev = MapFixtures.peer("Dev")
        val nodes = listOf(
            MapFixtures.own(maya),
            MapFixtures.own(radio),
            // Dev only reported by a repeater: no card.
            MapFixtures.reported(maya, hint = byteArrayOf(7, 7, 7)).copy(peer = dev),
        )
        assertSame(nodes[0], cardPin(maya, nodes))
        assertNull(cardPin(radio, nodes))
        assertNull(cardPin(dev, nodes))
    }
}
