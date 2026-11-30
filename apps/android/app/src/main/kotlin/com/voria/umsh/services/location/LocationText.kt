package com.voria.umsh.services.location

import android.icu.text.MeasureFormat
import android.icu.text.NumberFormat
import android.icu.util.Measure
import android.icu.util.ULocale
import com.voria.umsh.designsystem.Lengths
import java.util.Locale

/** A location cell's width, as the user reads it. */
object LocationText {
    /**
     * The bare measurement in the reader's measurement system (P5-D13), in
     * whichever unit keeps it readable, with one decimal below 10:
     * "2,505 km", "9.8 km", "611 m", "2.4 m", "15 cm", or "1.6 mi",
     * "2,005 ft", "7.9 ft", "5.9 in".
     */
    fun cellSize(meters: Double, locale: Locale): String {
        val (value, unit) = Lengths.readable(meters, Lengths.imperial(locale))
        val digits = if (value < 10) 1 else 0
        val uLocale = ULocale.forLocale(locale)
        val number = NumberFormat.getInstance(uLocale).apply {
            minimumFractionDigits = digits
            maximumFractionDigits = digits
        }
        return MeasureFormat.getInstance(uLocale, MeasureFormat.FormatWidth.SHORT, number).format(Measure(value, unit.icu()))
    }
}
