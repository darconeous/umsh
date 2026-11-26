package com.voria.umsh.features.peers

import com.voria.umsh.core.regionCodeFromString
import com.voria.umsh.models.Octets
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** The display-text port (P4-D4), against iOS's `RegionCodeText`, over the core's own encoding. */
class RegionLabelTest {
    @Test
    fun aShortCodeIsShownUppercase() {
        assertEquals("SJC", regionText("sjc"))
        assertEquals("SJC", regionText("SJC"))
        assertEquals("US", regionText("us"))
        assertEquals("7", regionText("7"))
    }

    @Test
    fun aHexCodeIsShownInTheOneSpelling() {
        assertEquals("0xC0F9", regionText("0xc0f9"))
        assertEquals("0xC0F9", regionText("0XC0F9"))
    }

    @Test
    fun aNameIsShownAsWritten() {
        assertEquals("Bay Area", regionText("Bay Area"))
        assertEquals("pacific-northwest", regionText("pacific-northwest"))
    }

    @Test
    fun textTheCoreRefusesIsShownUnchanged() {
        assertEquals("", regionText(""))
    }

    @Test
    fun onlyOneToThreeAsciiLettersOrDigitsAreShortCodes() {
        assertTrue(isShortRegionCode("A"))
        assertTrue(isShortRegionCode("a1z"))
        assertFalse(isShortRegionCode(""))
        assertFalse(isShortRegionCode("ABCD"))
        assertFalse(isShortRegionCode("é"))
        assertFalse(isShortRegionCode("A-B"))
    }

    /** A code's label is its short code, else its hex, never a name (P4-D6). */
    @Test
    fun aCodeIsLabeledByItsShortCodeOrItsHex() {
        assertEquals("EUG", regionLabel(Octets(regionCodeFromString("eug"))))
        val hashed = regionCodeFromString("Bay Area")
        assertEquals("0x" + hashed.joinToString("") { "%02X".format(it.toInt() and 0xFF) }, regionLabel(Octets(hashed)))
    }
}
