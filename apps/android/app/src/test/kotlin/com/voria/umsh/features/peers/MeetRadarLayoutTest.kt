package com.voria.umsh.features.peers

import androidx.compose.ui.unit.dp
import kotlin.math.abs
import kotlin.math.min
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** Where devices sit on the radar and how large it is drawn (iOS `MeetRadarLayout`). */
class MeetRadarLayoutTest {
    private fun apart(a: Double, b: Double): Double {
        val difference = abs(a - b) % 360
        return min(difference, 360 - difference)
    }

    @Test
    fun radarAnglesKeepClearOfEachOther() {
        // Greedy placement always finds room for four.
        val taken = mutableListOf<Double>()
        for (id in 1L..4L) taken += MeetRadarLayout.angle(id, taken)
        for (i in taken.indices) {
            for (j in i + 1 until taken.size) {
                assertTrue("${taken[i]} and ${taken[j]}", apart(taken[i], taken[j]) >= MeetRadarLayout.SEPARATION)
            }
        }
        assertTrue(taken.all { it >= 0 && it < 360 })
    }

    @Test
    fun anEmptyRadarGivesEachItsPreferredAngle() {
        for (id in listOf(0L, 1L, 0xFFFF_FFFFL)) {
            val preferred = MeetRadarLayout.preferredAngle(id)
            assertTrue("$id: $preferred", preferred in 0.0..360.0)
            assertEquals(preferred, MeetRadarLayout.angle(id, emptyList()), 0.0)
        }
    }

    @Test
    fun placingKeepsTheAnglesOfDevicesStillListed() {
        val first = MeetRadarLayout.place(emptyMap(), listOf(1L, 2L, 3L))
        assertEquals(listOf(1L, 2L, 3L), first.keys.toList())
        // One leaves and another comes: those that stay never move.
        val second = MeetRadarLayout.place(first, listOf(3L, 1L, 9L))
        assertEquals(setOf(1L, 3L, 9L), second.keys)
        assertEquals(first[1L], second[1L])
        assertEquals(first[3L], second[3L])
        assertTrue(apart(second.getValue(9L), second.getValue(1L)) >= MeetRadarLayout.SEPARATION)
        assertTrue(apart(second.getValue(9L), second.getValue(3L)) >= MeetRadarLayout.SEPARATION)
    }

    @Test
    fun nearerDevicesSitNearerTheCenter() {
        assertEquals(0.56, MeetRadarLayout.radiusFraction(3), 0.0)
        assertEquals(0.65, MeetRadarLayout.radiusFraction(2), 0.0)
        assertEquals(0.74, MeetRadarLayout.radiusFraction(1), 0.0)
        assertEquals(0.83, MeetRadarLayout.radiusFraction(0), 0.0)
        assertEquals(0.70, MeetRadarLayout.radiusFraction(null), 0.0)
    }

    @Test
    fun theRadarFillsWhatIsLeftBetweenItsBounds() {
        assertEquals(250.dp, MeetRadarLayout.fittedDiameter(viewportHeight = 700.dp, othersHeight = 450.dp, width = 360.dp))
        // Room to spare: no larger than the largest.
        assertEquals(320.dp, MeetRadarLayout.fittedDiameter(viewportHeight = 1000.dp, othersHeight = 300.dp, width = 600.dp))
        // Too little: the smallest, and the page scrolls.
        assertEquals(180.dp, MeetRadarLayout.fittedDiameter(viewportHeight = 500.dp, othersHeight = 450.dp, width = 360.dp))
        // Never wider than the page.
        assertEquals(288.dp, MeetRadarLayout.fittedDiameter(viewportHeight = 1000.dp, othersHeight = 300.dp, width = 288.dp))
    }
}
