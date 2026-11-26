package com.voria.umsh.features.map

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/** The scale bar's round lengths: 1, 2 or 5 × 10ⁿ of the road unit. */
class ScaleChipTest {
    @Test
    fun roundsDownToOneTwoOrFive() {
        assertEquals(1.0, ScaleBar.roundDown(1.9), 0.0)
        assertEquals(2.0, ScaleBar.roundDown(4.99), 0.0)
        assertEquals(5.0, ScaleBar.roundDown(9.9), 0.0)
        assertEquals(500.0, ScaleBar.roundDown(720.0), 0.0)
        assertEquals(0.2, ScaleBar.roundDown(0.3), 1e-12)
    }

    @Test
    fun metricCountsMetersThenKilometers() {
        // 72 dp at 20 m/dp is 1440 m: a whole kilometer fits.
        val km = ScaleBar.of(20.0, 72f, imperial = false)!!
        assertEquals(ScaleBar.Unit.Kilometer, km.unit)
        assertEquals(1.0, km.value, 0.0)
        assertEquals(50f, km.lengthDp, 1e-4f)
        // 72 dp at 5 m/dp is 360 m.
        val m = ScaleBar.of(5.0, 72f, imperial = false)!!
        assertEquals(ScaleBar.Unit.Meter, m.unit)
        assertEquals(200.0, m.value, 0.0)
        assertEquals(40f, m.lengthDp, 1e-4f)
    }

    @Test
    fun imperialCountsFeetThenMiles() {
        val miles = ScaleBar.of(100.0, 72f, imperial = true)!!
        assertEquals(ScaleBar.Unit.Mile, miles.unit)
        assertEquals(2.0, miles.value, 0.0)
        val feet = ScaleBar.of(1.0, 72f, imperial = true)!!
        assertEquals(ScaleBar.Unit.Foot, feet.unit)
        assertEquals(200.0, feet.value, 0.0)
    }

    @Test
    fun nothingWithoutAScale() {
        assertNull(ScaleBar.of(0.0, 72f, imperial = false))
    }
}
