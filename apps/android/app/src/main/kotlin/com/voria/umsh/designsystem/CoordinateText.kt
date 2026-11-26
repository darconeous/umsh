package com.voria.umsh.designsystem

import java.util.Locale
import kotlin.math.ceil
import kotlin.math.log10

/**
 * Coordinates as text meant to be pasted somewhere and work there (a
 * map's search, a message, a `geo:` link): decimal degrees with the point
 * whatever the locale, no label or degree signs, and only the digits the
 * location's cell supports.
 */
object CoordinateText {
    private const val METERS_PER_DEGREE = 111_320.0

    /**
     * How many decimals of a degree a cell of [cellMeters] supports (iOS
     * `LocationPresentation.coordinateDecimals`); five when the size is
     * unknown. Finer digits would be invented.
     */
    fun digits(cellMeters: Double?): Int {
        cellMeters ?: return 5
        return ceil(log10(METERS_PER_DEGREE / maxOf(cellMeters, 0.01))).toInt().coerceIn(0, 7)
    }

    /** One coordinate at [digits] decimals, in `Locale.ROOT`: "44.05210". */
    fun degrees(value: Double, digits: Int): String = String.format(Locale.ROOT, "%.${digits}f", value)

    /** "44.05210, -123.08680": the pair as Copy coordinates puts it on the clipboard. */
    fun pair(latitude: Double, longitude: Double, cellMeters: Double?): String {
        val digits = digits(cellMeters)
        return "${degrees(latitude, digits)}, ${degrees(longitude, digits)}"
    }
}
