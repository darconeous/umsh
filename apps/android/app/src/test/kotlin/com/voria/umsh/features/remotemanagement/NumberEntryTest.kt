package com.voria.umsh.features.remotemanagement

import com.voria.umsh.features.remotemanagement.fields.NumberBox
import com.voria.umsh.features.remotemanagement.fields.NumberEntry
import com.voria.umsh.features.remotemanagement.fields.NumberEntry.Reading
import java.util.Locale
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * How a number box reads and shows what is typed in it, ported from iOS
 * `ManagementDraftTests.swift` (reading what was typed, bug 14; writing it
 * to the draft, bug 5).
 */
class NumberEntryTest {
    private val german = NumberEntry(Locale.GERMANY)
    private val american = NumberEntry(Locale.US)

    @Test
    fun eachLocaleReadsItsOwnDecimalPoint() {
        assertEquals(Reading.Value(47.12345), german.decimal("47,12345"))
        assertEquals(Reading.Value(47.12345), american.decimal("47.12345"))
        assertEquals(Reading.Value(-122.5), german.decimal("-122,5"))
    }

    /**
     * A right-to-left locale formats a negative with a bidi mark before its
     * minus (U+200E in he and fa, U+061C in ar), and its own digits and
     * separator: what a box formats, it reads back, and so does an edit to it.
     */
    @Test
    fun aRightToLeftLocaleReadsItsOwnNegatives() {
        listOf("he", "ar", "fa").map { NumberEntry(Locale.forLanguageTag(it)) }.forEach { entry ->
            val shown = entry.text(-120.04421, 5)
            assertEquals(shown, Reading.Value(-120.04421), entry.decimal(shown))
            assertEquals(shown, Reading.Value(-120.04425), entry.decimal(shown.dropLast(1) + entry.text(5L)))
            assertEquals(Reading.Value(-12L), entry.integer(entry.text(-12L)))
        }
    }

    @Test
    fun theOtherConventionIsNoNumberRatherThanAWrongOne() {
        assertEquals(Reading.Invalid, german.decimal("47.12345"))
        assertEquals(Reading.Invalid, american.decimal("47,12345"))
        assertEquals(Reading.Invalid, german.integer("47.12345"))
        assertEquals(Reading.Invalid, american.integer("47,12345"))
    }

    @Test
    fun aCoordinateFormatsBackAsItWasTyped() {
        assertEquals("47,12345", german.text(47.12345, 5))
        assertEquals("47.12345", american.text(47.12345, 5))
        assertEquals(Reading.Value(-122.41942), german.decimal(german.text(-122.41942, 5)))
        assertEquals(Reading.Value(-122.41942), american.decimal(american.text(-122.41942, 5)))
    }

    @Test
    fun anIntegerFieldTakesNoGroupingAndNoFraction() {
        assertEquals(Reading.Invalid, german.integer("915.000"))
        assertEquals(Reading.Invalid, american.integer("915,000"))
        assertEquals(Reading.Invalid, german.integer("915,5"))
        assertEquals(Reading.Invalid, american.integer("915.5"))
        assertEquals(Reading.Value(915_000L), american.integer("915000"))
        assertEquals(Reading.Value(915_000L), german.integer("915000"))
        assertEquals("915000", american.text(915_000L))
        assertEquals("915000", german.text(915_000L))
    }

    @Test
    fun textThatIsNotWhollyANumberIsNone() {
        for (text in listOf("-", "-9x", "9x", "1 234", " 5", "5 ", "+")) {
            assertEquals(text, Reading.Invalid, american.integer(text))
            assertEquals(text, Reading.Invalid, american.decimal(text))
        }
        assertEquals(Reading.Empty, american.integer(""))
        assertEquals(Reading.Empty, american.decimal(""))
        assertEquals(Reading.Invalid, american.integer("99999999999999999999"))
    }

    @Test
    fun theTypographicMinusIsAMinus() {
        // What a locale that writes U+2212 shows, and what the boards draw.
        assertEquals(Reading.Value(-123.0868), american.decimal("−123.0868"))
        assertEquals(Reading.Value(-90L), american.integer("−90"))
    }

    /**
     * Type [steps] one after another into an optional box holding [start],
     * writing each edit into the field the way the box does.
     */
    private fun type(steps: List<String>, start: Long?, allowsEmpty: Boolean): Long? {
        val box = NumberBox<Long>()
        var value = start
        for (text in steps) {
            val write = box.typed(text, american.integer(text), allowsEmpty)
            if (write is NumberBox.Write.Value) {
                if (allowsEmpty) value = write.value else write.value?.let { value = it }
            }
        }
        return value
    }

    @Test
    fun aHalfTypedNumberWritesNothing() {
        val box = NumberBox<Long>()
        assertEquals(NumberBox.Write.Nothing, box.typed("-", american.integer("-"), allowsEmpty = true))
        assertEquals(NumberBox.Write.Nothing, box.typed("-9x", american.integer("-9x"), allowsEmpty = true))
        assertEquals("-9x", box.text)
        // Typed from empty toward -90, Apply at "-" finds the field as it was.
        assertEquals(null, type(listOf("", "-"), null, allowsEmpty = true))
        assertEquals(-70L, type(listOf("-"), -70, allowsEmpty = true))
        assertEquals(-90L, type(listOf("", "-", "-9", "-90"), null, allowsEmpty = true))
    }

    @Test
    fun emptyIsAValueOnlyWhereTheFieldAllowsIt() {
        val box = NumberBox<Long>()
        assertEquals(NumberBox.Write.Value<Long>(null), box.typed("", Reading.Empty, allowsEmpty = true))
        assertEquals(NumberBox.Write.Nothing, box.typed("", Reading.Empty, allowsEmpty = false))
        assertEquals(868_000L, type(listOf(""), 868_000, allowsEmpty = false))
        assertEquals(NumberBox.Write.Value(-90L), box.typed("-90", american.integer("-90"), allowsEmpty = true))
    }

    @Test
    fun aBoxAtRestShowsTheValueApplyWouldUse() {
        val format = { value: Long -> american.text(value) }
        val box = NumberBox<Long>()
        box.typed("-", american.integer("-"), allowsEmpty = true)
        assertEquals("-70", box.shown(-70, focused = false, reading = Reading.Invalid, allowsEmpty = true, format = format))
        assertEquals("", box.shown(null, focused = false, reading = Reading.Invalid, allowsEmpty = true, format = format))
        assertEquals("915000", box.shown(915_000, focused = false, reading = Reading.Invalid, allowsEmpty = false, format = format))
    }

    @Test
    fun aValueFromElsewhereShowsUnlessTheOperatorIsMidNumber() {
        val format = { value: Long -> american.text(value) }
        val read = { text: String -> american.integer(text) }
        val box = NumberBox<Long>()
        // Editing starts from the value on screen.
        box.begin(917_500, format)
        assertEquals("917500", box.text)
        // Its own write is never reformatted under the operator.
        box.typed("0915", read("0915"), allowsEmpty = false)
        assertEquals("0915", box.shown(915, focused = true, reading = read(box.text), allowsEmpty = false, format = format))
        // Partway through a number, the text stays whatever the value does.
        box.typed("-", read("-"), allowsEmpty = true)
        assertEquals("-", box.shown(-70, focused = true, reading = read(box.text), allowsEmpty = true, format = format))
        box.typed("", read(""), allowsEmpty = false)
        assertEquals("", box.shown(868_000, focused = true, reading = read(box.text), allowsEmpty = false, format = format))
        // An emptied optional box is the empty value, until one is chosen elsewhere.
        assertEquals("", box.shown(null, focused = true, reading = read(box.text), allowsEmpty = true, format = format))
        assertEquals("-90", box.shown(-90, focused = true, reading = read(box.text), allowsEmpty = true, format = format))
        // A focused box holding a number shows a value chosen elsewhere, such
        // as a preset, rather than one Apply would not use.
        box.typed("915000", read("915000"), allowsEmpty = false)
        assertEquals("917500", box.shown(917_500, focused = true, reading = read(box.text), allowsEmpty = false, format = format))
    }
}
