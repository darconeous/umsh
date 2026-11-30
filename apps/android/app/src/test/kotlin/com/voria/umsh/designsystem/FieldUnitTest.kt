package com.voria.umsh.designsystem

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** Number fields' units (P5-D19) and heights in the reader's system (P5-D13). */
class FieldUnitTest {
    @Test
    fun everyUnitHasASymbolAndASpokenName() {
        for (unit in FieldUnit.entries) {
            assertNotEquals("$unit's symbol", 0, unit.symbol)
        }
        // ICU has no dBm or dB; those two are named by strings of ours, the rest by ICU.
        assertEquals(setOf(FieldUnit.Dbm, FieldUnit.Db), FieldUnit.entries.filter { it.namedByApp }.toSet())
    }

    @Test
    fun aHeightConvertsOnlyWhenShownInFeet() {
        assertEquals(1_204L, Lengths.shown(1_204, FieldUnit.Meters))
        assertEquals(1_204L, Lengths.shown(1_204, null))
        assertEquals(3_950L, Lengths.shown(1_204, FieldUnit.Feet))
        assertEquals(1_204L, Lengths.stored(3_950, FieldUnit.Feet))
        assertEquals(-131L, Lengths.shown(-40, FieldUnit.Feet))
        assertEquals(-40L, Lengths.stored(-131, FieldUnit.Feet))
    }

    /** What is shown in feet and typed back unchanged stores the meters it came from. */
    @Test
    fun feetShownAndTypedBackStoreTheSameMeters() {
        for (meters in -500L..9_000L) {
            assertEquals(meters, Lengths.stored(Lengths.shown(meters, FieldUnit.Feet), FieldUnit.Feet))
        }
    }

    @Test
    fun aCellSizeTakesTheReadableUnitOfItsSystem() {
        assertEquals(Lengths.MeasureUnitKind.Kilometer, Lengths.readable(2_505_000.0, imperial = false).second)
        assertEquals(Lengths.MeasureUnitKind.Meter, Lengths.readable(611.0, imperial = false).second)
        assertEquals(Lengths.MeasureUnitKind.Centimeter, Lengths.readable(0.15, imperial = false).second)
        val (miles, mileUnit) = Lengths.readable(2_505_000.0, imperial = true)
        assertEquals(Lengths.MeasureUnitKind.Mile, mileUnit)
        assertEquals(1_556.5, miles, 0.1)
        val (feet, footUnit) = Lengths.readable(611.0, imperial = true)
        assertEquals(Lengths.MeasureUnitKind.Foot, footUnit)
        assertEquals(2_004.6, feet, 0.1)
        assertEquals(Lengths.MeasureUnitKind.Inch, Lengths.readable(0.15, imperial = true).second)
        assertTrue(Lengths.readable(1_609.0, imperial = true).second == Lengths.MeasureUnitKind.Foot)
        assertFalse(Lengths.readable(1_610.0, imperial = true).second == Lengths.MeasureUnitKind.Foot)
    }
}
