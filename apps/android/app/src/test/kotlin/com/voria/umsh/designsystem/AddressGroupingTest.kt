package com.voria.umsh.designsystem

import androidx.compose.ui.text.AnnotatedString
import org.junit.Assert.assertEquals
import org.junit.Test

class AddressGroupingTest {
    /** identity.svg board 1: six groups, then five. */
    @Test
    fun groupsOfFour() {
        val address = "Ju8QmN2rT5vXbC7kLpZ4wYhD9sFgE3aRtUiKqP6nM1xW"
        assertEquals(44, address.length)
        assertEquals(
            "Ju8Q mN2r T5vX bC7k LpZ4 wYhD 9sFg E3aR tUiK qP6n M1xW",
            AddressGrouping.grouped(address),
        )
    }

    @Test
    fun leadingPaddingIsKept() {
        assertEquals("111t hX6L ZfHD ZZKU s92f ebYZ hYRc Xddm zfzF 2NvT kPNE", AddressGrouping.grouped("111thX6LZfHDZZKUs92febYZhYRcXddmzfzF2NvTkPNE"))
    }

    @Test
    fun identifierPlaceholdersAreIsolated() {
        val text = withIdentifiers("Node hint 0", listOf("AP5R"), monospace = false)
        assertEquals("Node hint ⁦AP5R⁩", text.text)
        assertEquals(1, text.getTtsAnnotations(0, text.length).size)
    }

    /** A typed address shows in groups, and every cursor position maps there and back. */
    @Test
    fun aTypedAddressShowsInGroups() {
        val typed = "Hx3mW8cRt2"
        val shown = AddressGrouping.transformation.filter(AnnotatedString(typed))
        assertEquals("Hx3m W8cR t2", shown.text.text)
        val mapping = shown.offsetMapping
        assertEquals(listOf(0, 1, 2, 3, 4, 6, 7, 8, 9, 11, 12), (0..typed.length).map(mapping::originalToTransformed))
        (0..typed.length).forEach { offset -> assertEquals(offset, mapping.transformedToOriginal(mapping.originalToTransformed(offset))) }
        // The space itself belongs to the group before it.
        assertEquals(4, mapping.transformedToOriginal(4))
        assertEquals(8, mapping.transformedToOriginal(shown.text.length - 3))
        assertEquals(typed.length, mapping.transformedToOriginal(shown.text.length))
        assertEquals("", AddressGrouping.transformation.filter(AnnotatedString("")).text.text)
    }
}
