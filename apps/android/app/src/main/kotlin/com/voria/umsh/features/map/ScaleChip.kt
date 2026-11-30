package com.voria.umsh.features.map

import com.voria.umsh.designsystem.Lengths
import android.icu.text.MeasureFormat
import android.icu.text.NumberFormat
import android.icu.util.Measure
import android.icu.util.MeasureUnit
import android.icu.util.ULocale
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.unit.dp
import kotlin.math.floor
import kotlin.math.log10
import kotlin.math.pow
import com.voria.umsh.designsystem.UnscaledText

/** A scale bar's length: a round number of a road unit, and how long it draws. */
data class ScaleBar(val value: Double, val unit: Unit, val lengthDp: Float) {
    enum class Unit(val meters: Double) { Meter(1.0), Kilometer(1_000.0), Foot(0.3048), Mile(1_609.344) }

    companion object {
        /**
         * The longest round length (1, 2 or 5 × 10ⁿ) that fits in [maxDp] at
         * [metersPerDp], in the locale's road unit: meters then kilometers, or
         * feet then miles. Null when nothing measurable fits.
         */
        fun of(metersPerDp: Double, maxDp: Float, imperial: Boolean): ScaleBar? {
            if (metersPerDp <= 0 || maxDp <= 0) return null
            val maxMeters = metersPerDp * maxDp
            val (small, large) = if (imperial) Unit.Foot to Unit.Mile else Unit.Meter to Unit.Kilometer
            // A whole large unit fits: count in it. Otherwise the small one.
            val unit = if (maxMeters >= large.meters) large else small
            val value = roundDown(maxMeters / unit.meters)
            if (value <= 0) return null
            return ScaleBar(value, unit, (value * unit.meters / metersPerDp).toFloat())
        }

        /** The largest 1, 2 or 5 × 10ⁿ no greater than [limit]. */
        fun roundDown(limit: Double): Double {
            if (limit <= 0) return 0.0
            val magnitude = 10.0.pow(floor(log10(limit)))
            val leading = limit / magnitude
            val step = when {
                leading >= 5 -> 5.0
                leading >= 2 -> 2.0
                else -> 1.0
            }
            return step * magnitude
        }
    }
}

/**
 * The map's scale (`map.svg` 1): a bar a round number of the road unit long
 * and its length in words, at the map's bottom-start above the sheet.
 * Decorative to TalkBack: the list says how far each node is.
 * [metersPerDp] is read here, so the camera's motion recomposes only the chip.
 */
@Composable
fun ScaleChip(metersPerDp: () -> Double, modifier: Modifier = Modifier) {
    val locale = LocalConfiguration.current.locales[0]
    val uLocale = remember(locale) { ULocale.forLocale(locale) }
    val imperial = remember(locale) { Lengths.imperial(locale) }
    val bar = ScaleBar.of(metersPerDp(), MAX_DP, imperial) ?: return
    val format = remember(uLocale) {
        MeasureFormat.getInstance(uLocale, MeasureFormat.FormatWidth.SHORT, NumberFormat.getInstance(uLocale).apply { maximumFractionDigits = 0 })
    }
    val text = format.format(Measure(bar.value, bar.unit.measure))
    val colors = MaterialTheme.colorScheme
    Row(
        modifier
            .clearAndSetSemantics {}
            .background(colors.surface.copy(alpha = 0.85f), RoundedCornerShape(50))
            .padding(horizontal = 10.dp, vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        val ink = colors.onSurface
        // A bar with an end tick at each side: "|____|".
        Canvas(Modifier.width(bar.lengthDp.dp).height(8.dp)) {
            val stroke = 1.5.dp.toPx()
            drawLine(ink, Offset(0f, size.height - stroke / 2), Offset(size.width, size.height - stroke / 2), stroke)
            drawLine(ink, Offset(stroke / 2, 0f), Offset(stroke / 2, size.height), stroke)
            drawLine(ink, Offset(size.width - stroke / 2, 0f), Offset(size.width - stroke / 2, size.height), stroke)
        }
        // Part of the map, at its size whatever the font scale (`large-text.svg` AQ-5).
        UnscaledText { Text(text, style = MaterialTheme.typography.labelSmall, color = colors.onSurface) }
    }
}

private val ScaleBar.Unit.measure: MeasureUnit
    get() = when (this) {
        ScaleBar.Unit.Meter -> MeasureUnit.METER
        ScaleBar.Unit.Kilometer -> MeasureUnit.KILOMETER
        ScaleBar.Unit.Foot -> MeasureUnit.FOOT
        ScaleBar.Unit.Mile -> MeasureUnit.MILE
    }

/** The longest the bar may draw. */
private const val MAX_DP = 72f
