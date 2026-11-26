package com.voria.umsh.features.regions

import java.text.DecimalFormatSymbols
import java.util.Locale

/**
 * A coordinate typed into Regions for this place: decimal degrees, more
 * leniently than iOS's `Double(text)` (DP4): `-`, U+2212 or the locale's
 * minus; `.` or the locale's decimal separator; ASCII or the locale's
 * digits; surrounding spaces ignored. Nothing else, so grouping, a second
 * separator or a stray letter is no coordinate rather than a wrong one.
 */
class CoordinateEntry(locale: Locale) {
    private val symbols = DecimalFormatSymbols.getInstance(locale)

    /** A latitude, −90 to 90; null for anything else. */
    fun latitude(text: String): Double? = read(text)?.takeIf { it in -90.0..90.0 }

    /** A longitude, −180 to 180; null for anything else. */
    fun longitude(text: String): Double? = read(text)?.takeIf { it in -180.0..180.0 }

    private fun read(typed: String): Double? {
        val text = typed.filterNot { Character.getType(it) == Character.FORMAT.toInt() }.trim()
        if (text.isEmpty()) return null
        val ascii = StringBuilder()
        var index = 0
        if (text[0] == '-' || text[0] == MINUS || text[0] == symbols.minusSign) {
            ascii.append('-')
            index = 1
        }
        var digits = 0
        var separated = false
        while (index < text.length) {
            val char = text[index]
            val digit = digit(char)
            when {
                digit != null -> {
                    ascii.append(digit)
                    digits++
                }
                !separated && (char == '.' || char == symbols.decimalSeparator) -> {
                    ascii.append('.')
                    separated = true
                }
                else -> return null
            }
            index++
        }
        if (digits == 0) return null
        return ascii.toString().toDoubleOrNull()?.takeIf { it.isFinite() }
    }

    private fun digit(char: Char): Char? = when {
        char in '0'..'9' -> char
        char - symbols.zeroDigit in 0..9 -> '0' + (char - symbols.zeroDigit)
        else -> null
    }

    private companion object {
        const val MINUS = '−'
    }
}
