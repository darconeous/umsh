package com.voria.umsh.features.map

import com.voria.umsh.features.peers.PeerDistance
import org.junit.Assert.assertEquals
import org.junit.Test

/** A cell's circle is a closed geodesic ring as wide as the cell, at any latitude. */
class CellPolygonsTest {
    @Test
    fun ringIsClosedAndTheRightRadius() {
        for (latitude in listOf(0.0, 38.9, 70.0)) {
            val center = LatLon(latitude, -120.1)
            val ring = CellPolygons.circle(center, 305.5)
            assertEquals(CellPolygons.VERTICES + 1, ring.size)
            assertEquals(ring.first(), ring.last())
            ring.forEach { point ->
                assertEquals(305.5, PeerDistance.meters(center.latitude, center.longitude, point.latitude, point.longitude), 0.01)
            }
        }
    }
}
