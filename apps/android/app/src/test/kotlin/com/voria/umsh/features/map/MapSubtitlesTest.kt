package com.voria.umsh.features.map

import com.voria.umsh.features.map.MapFixtures.HOUR
import com.voria.umsh.features.map.MapFixtures.MINUTE
import com.voria.umsh.features.map.MapFixtures.NOW
import com.voria.umsh.features.map.MapFixtures.own
import com.voria.umsh.features.map.MapFixtures.peer
import com.voria.umsh.features.map.MapFixtures.reported
import com.voria.umsh.designsystem.PeerAvatarShape
import com.voria.umsh.models.DisplayNames
import com.voria.umsh.services.format.Collation
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Row titles, subtitles, cells drawn and list order, as iOS `MapNodeListCard`. */
class MapSubtitlesTest {
    private val names = DisplayNames("Unnamed node", "Companion radio", "Private", "Public", "EMERGENCY")
    private val naming = MapNaming(names, "Repeater hint %1\$s")
    private val collation = Collation { a, b -> a.compareTo(b, ignoreCase = true) }

    @Test
    fun titles() {
        assertEquals("Maya", naming.title(own(peer("Maya"))))
        assertEquals("Unnamed node", naming.title(own(peer(null))))
        assertEquals("Repeater hint ⁦" + "8C*" + "⁩", naming.title(reported(peer("Spencer"))))
        assertEquals("Ridge", naming.title(reported(peer("Spencer"), relayedName = "Ridge")))
    }

    @Test
    fun ownClaimsShowASecondAgeOnlyPastFourHours() {
        val fresh = own(peer("a"), lastHeard = NOW - 18 * MINUTE, reportedAt = NOW - 4 * HOUR)
        assertEquals(MapSubtitle.Heard(NOW - 18 * MINUTE, null), MapNodes.subtitle(fresh))
        val stale = own(peer("b"), lastHeard = NOW - 18 * MINUTE, reportedAt = NOW - 18 * MINUTE - 4 * HOUR - 1)
        assertEquals(MapSubtitle.Heard(NOW - 18 * MINUTE, NOW - 18 * MINUTE - 4 * HOUR - 1), MapNodes.subtitle(stale))
        // Never heard: no line at all.
        assertNull(MapNodes.subtitle(own(peer("c"), heardAsOf = null, lastHeard = null)))
    }

    @Test
    fun reportsNameTheirReporter() {
        val spencer = peer("Spencer")
        assertEquals(MapSubtitle.Reported(spencer, NOW - 20 * MINUTE), MapNodes.subtitle(reported(spencer)))
        assertEquals(MapSubtitle.Reported(spencer, null), MapNodes.subtitle(reported(spencer, lastHeard = null)))
    }

    @Test
    fun cellsDrawnWhenCoarseReportedOrSelected() {
        val fine = own(peer("a"))
        assertFalse(MapNodes.drawsCell(fine, selected = false))
        assertTrue(MapNodes.drawsCell(fine, selected = true))
        assertTrue(MapNodes.drawsCell(own(peer("b"), cellMeters = 5_000.0), selected = false))
        assertTrue(MapNodes.drawsCell(reported(peer("c")), selected = false))
        assertFalse(MapNodes.drawsCell(own(peer("d"), cellMeters = null), selected = true))
    }

    @Test
    fun nearestFirstFromTheRadioElseByName() {
        val far = own(peer("Alpha"), latitude = 39.5)
        val near = own(peer("Zulu"), latitude = 38.91)
        val mid = own(peer("Mike"), latitude = 39.0)
        val origin = LatLon(38.9, -120.1)
        assertEquals(listOf(near, mid, far), MapNodes.ordered(listOf(far, near, mid), origin, naming, collation))
        assertEquals(listOf(far, mid, near), MapNodes.ordered(listOf(far, near, mid), null, naming, collation))
    }

    @Test
    fun aHintOnlyNodeIsAHexagon() {
        assertEquals(PeerAvatarShape.Hexagon, MapNodes.shape(reported(peer("x"))))
        assertEquals(PeerAvatarShape.Circle, MapNodes.shape(own(peer("y"))))
    }
}
