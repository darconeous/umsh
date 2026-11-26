package com.voria.umsh.features.regions

import java.util.Locale
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/** Typed coordinates in Regions for this place: more lenient than iOS's `Double(text)` (DP4), never wrong. */
class CoordinateEntryTest {
    private val us = CoordinateEntry(Locale.US)
    private val de = CoordinateEntry(Locale.GERMANY)

    @Test
    fun aPlainDecimalReads() {
        assertEquals(44.0521, us.latitude("44.0521")!!, 0.0)
        assertEquals(-123.0868, us.longitude("-123.0868")!!, 0.0)
        assertEquals(37.0, us.latitude(" 37 ")!!, 0.0)
    }

    @Test
    fun theTypographicMinusReads() {
        assertEquals(-123.0868, us.longitude("−123.0868")!!, 0.0)
        assertEquals(-123.0868, de.longitude("−123,0868")!!, 0.0)
    }

    @Test
    fun eitherSeparatorReadsInACommaLocale() {
        assertEquals(44.0521, de.latitude("44,0521")!!, 0.0)
        assertEquals(44.0521, de.latitude("44.0521")!!, 0.0)
    }

    @Test
    fun groupingAndStrayTextAreNoCoordinate() {
        assertNull(us.latitude("44.05.21"))
        assertNull(us.longitude("1,234.5"))
        assertNull(de.latitude("44,05,21"))
        assertNull(us.latitude("44.05N"))
        assertNull(us.latitude("-"))
        assertNull(us.latitude(""))
        assertNull(us.latitude("4 4"))
    }

    @Test
    fun outOfRangeIsNoCoordinate() {
        assertNull(us.latitude("90.5"))
        assertNull(us.longitude("-180.01"))
        assertEquals(90.0, us.latitude("90")!!, 0.0)
        assertEquals(-180.0, us.longitude("-180")!!, 0.0)
    }
}
