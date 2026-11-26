package com.voria.umsh.features.remotemanagement

import android.content.res.Resources
import androidx.compose.runtime.Composable
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.res.stringResource
import com.voria.umsh.R
import com.voria.umsh.core.MobileApplyWarning
import com.voria.umsh.core.ruleAbbreviation
import com.voria.umsh.core.ruleOffsetMin
import com.voria.umsh.services.location.LocationText
import com.voria.umsh.services.location.SharedPrecision
import java.util.Locale

/**
 * The editors' words for the values they pick from (§3.7), in the reader's
 * language. Plain functions over [Resources], so a picker's item labels
 * can be made outside composition.
 */
internal object EditorText {
    /** An announcement interval: "Every 4 hours", "Every 20 minutes", "Off". */
    fun interval(resources: Resources, seconds: Long): String {
        val (count, unit) = ValueFormats.intervalParts(seconds)
        val quantity = count.coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
        return when (unit) {
            ValueFormats.IntervalUnit.Off -> resources.getString(R.string.manage_interval_off)
            ValueFormats.IntervalUnit.Hours -> resources.getQuantityString(R.plurals.manage_interval_hours, quantity, quantity)
            ValueFormats.IntervalUnit.Minutes -> resources.getQuantityString(R.plurals.manage_interval_minutes, quantity, quantity)
            ValueFormats.IntervalUnit.Seconds -> resources.getQuantityString(R.plurals.manage_interval_seconds, quantity, quantity)
        }
    }

    /** A location cell's width: "611 m"; the precision itself for one the core does not size. */
    fun cellSize(precision: Int, locale: Locale): String =
        SharedPrecision.core.cellMeters(precision.toUByte())?.let { LocationText.cellSize(it, locale) } ?: precision.toString()

    /** A reported precision by its cell: "About 611 m". */
    fun precision(resources: Resources, precision: Int, locale: Locale): String =
        resources.getString(R.string.precision_about, cellSize(precision, locale))

    /**
     * A device's zone rule as it reads now: "PDT (UTC−07:00)", or the
     * offset alone for a zone named only by its offset (iOS
     * `formattedTimeZoneRule`); the rule itself when the core cannot read it.
     */
    fun zoneRule(resources: Resources, rule: String, nowSeconds: Long, locale: Locale): String {
        val minutes = ruleOffsetMin(rule, nowSeconds) ?: return rule
        val offset = ValueFormats.utcOffset(minutes.toInt(), locale)
        val name = ruleAbbreviation(rule, nowSeconds)
        return if (name == null || name == "UTC" || !name.all(Char::isLetter)) {
            offset
        } else {
            resources.getString(R.string.manage_time_zone_label, name, offset)
        }
    }

    /** The confirmation a review asks for before Apply, in iOS's words; null for one whose page comes later. */
    @Composable
    fun warning(warning: MobileApplyWarning?): ApplyWarning? = when (warning) {
        MobileApplyWarning.STRANDS_RADIO -> ApplyWarning(
            stringResource(R.string.manage_radio_warning_title),
            stringResource(R.string.manage_radio_warning_body),
        )
        // Bluetooth's, Wi-Fi's and Network's come with their pages (P4i).
        else -> null
    }

    @Composable
    fun locale(): Locale = LocalConfiguration.current.locales[0]
}
