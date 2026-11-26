package com.voria.umsh.features.remotemanagement.fields

import java.math.BigDecimal
import java.text.DecimalFormatSymbols
import java.text.NumberFormat
import java.util.Locale

/**
 * How the number boxes read and write numbers (iOS `NumberEntry`): the
 * locale's digits and decimal separator, never grouping.
 *
 * Grouping is refused rather than read leniently. A parse that accepted it
 * would read the other convention's decimal point as a grouping separator
 * ("47.12345" as 4,712,345 where `.` groups), turning a coordinate typed
 * the other way into a wrong number instead of no number.
 */
class NumberEntry(private val locale: Locale) {
    /** What a box's text amounts to. */
    sealed interface Reading<out T> {
        /** Nothing typed. */
        data object Empty : Reading<Nothing>

        data class Value<T>(val value: T) : Reading<T>

        /** Something typed that is not a number, or not yet one. */
        data object Invalid : Reading<Nothing>
    }

    private val symbols = DecimalFormatSymbols.getInstance(locale)

    /** A whole number. Text with a fractional part is not one. */
    fun integer(text: String): Reading<Long> = when (val read = read(text)) {
        Reading.Empty -> Reading.Empty
        Reading.Invalid -> Reading.Invalid
        is Reading.Value -> {
            val whole = read.value.stripTrailingZeros()
            if (whole.scale() > 0) {
                Reading.Invalid
            } else {
                try {
                    Reading.Value(whole.longValueExact())
                } catch (_: ArithmeticException) {
                    Reading.Invalid
                }
            }
        }
    }

    /** A number, the whole text read in the locale's convention. */
    fun decimal(text: String): Reading<Double> = when (val read = read(text)) {
        Reading.Empty -> Reading.Empty
        Reading.Invalid -> Reading.Invalid
        is Reading.Value -> read.value.toDouble().takeIf { it.isFinite() }?.let { Reading.Value(it) } ?: Reading.Invalid
    }

    /**
     * The whole text as a number, bidi controls aside: an optional minus
     * (the locale's, or `-`, or U+2212), then digits (the locale's or ASCII), then
     * optionally the locale's decimal separator and more digits.
     */
    private fun read(typed: String): Reading<BigDecimal> {
        // Bidi controls are not part of the number: a right-to-left locale
        // writes one before its minus (U+200E in he and fa, U+061C in ar),
        // so a value formatted here comes back with it.
        val text = typed.filterNot { Character.getType(it) == Character.FORMAT.toInt() }
        if (text.isEmpty()) return Reading.Empty
        if (text.indexOf(symbols.groupingSeparator) >= 0) return Reading.Invalid
        // A space is what a locale that groups with one also accepts as
        // grouping, so it is refused with the separator.
        if (text.any { it.isWhitespace() || Character.isSpaceChar(it) }) return Reading.Invalid
        val ascii = StringBuilder()
        var index = 0
        if (text[0] == '-' || text[0] == MINUS || text[0] == symbols.minusSign) {
            ascii.append('-')
            index = 1
        }
        var whole = 0
        while (index < text.length && digit(text[index]) != null) {
            ascii.append(digit(text[index]))
            whole++
            index++
        }
        if (whole == 0) return Reading.Invalid
        if (index < text.length && text[index] == symbols.decimalSeparator) {
            ascii.append('.')
            index++
            var fraction = 0
            while (index < text.length && digit(text[index]) != null) {
                ascii.append(digit(text[index]))
                fraction++
                index++
            }
            if (fraction == 0) return Reading.Invalid
        }
        if (index != text.length) return Reading.Invalid
        return Reading.Value(BigDecimal(ascii.toString()))
    }

    /** One digit, ASCII or the locale's own. */
    private fun digit(char: Char): Char? = when {
        char in '0'..'9' -> char
        char - symbols.zeroDigit in 0..9 -> '0' + (char - symbols.zeroDigit)
        else -> null
    }

    fun text(value: Long): String = NumberFormat.getIntegerInstance(locale).apply { isGroupingUsed = false }.format(value)

    fun text(value: Double, decimals: Int): String = NumberFormat.getNumberInstance(locale).apply {
        isGroupingUsed = false
        minimumFractionDigits = decimals
        maximumFractionDigits = decimals
    }.format(value)

    private companion object {
        const val MINUS = '−'
    }
}

/**
 * One number box's text, and when it follows the value it stands for
 * (iOS `NumberBox`).
 *
 * The text is the box's own: the draft holds only values. Each edit writes
 * a value when the text reads as one, and nothing when it does not (`-` on
 * the way to `-90`), so a half-typed number never reaches the draft. What
 * the box shows is worked out from the text and the value together, never
 * pushed into it after the fact, so a value that changes while the
 * operator types cannot overwrite a keystroke that landed in between.
 */
class NumberBox<T> {
    /** What one edit asks of the draft. */
    sealed interface Write<out T> {
        data object Nothing : Write<kotlin.Nothing>

        /** `null` for an emptied box where empty is a value. */
        data class Value<T>(val value: T?) : Write<T>
    }

    var text: String = ""
        private set

    fun typed(text: String, reading: NumberEntry.Reading<T>, allowsEmpty: Boolean): Write<T> {
        this.text = text
        return when (reading) {
            is NumberEntry.Reading.Value -> Write.Value(reading.value)
            NumberEntry.Reading.Empty -> if (allowsEmpty) Write.Value(null) else Write.Nothing
            NumberEntry.Reading.Invalid -> Write.Nothing
        }
    }

    /** Editing starts from the value on screen. */
    fun begin(value: T?, format: (T) -> String) {
        text = value?.let(format) ?: ""
    }

    /**
     * What the box shows. A box at rest shows [value], the value Apply
     * would use. A box being typed in shows its own text while that text is
     * not a value yet (`-`, `47,`, or emptied where empty is not a value)
     * or reads as [value], which every write it made does; a value chosen
     * elsewhere (a preset, a place on the map) shows instead.
     */
    fun shown(value: T?, focused: Boolean, reading: NumberEntry.Reading<T>, allowsEmpty: Boolean, format: (T) -> String): String {
        val formatted = value?.let(format) ?: ""
        if (!focused) return formatted
        return when (reading) {
            NumberEntry.Reading.Invalid -> text
            NumberEntry.Reading.Empty -> if (!allowsEmpty || value == null) text else formatted
            is NumberEntry.Reading.Value -> if (reading.value == value) text else formatted
        }
    }
}
