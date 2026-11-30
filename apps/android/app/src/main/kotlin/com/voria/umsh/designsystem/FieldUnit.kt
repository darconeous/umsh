package com.voria.umsh.designsystem

import android.content.res.Resources
import android.icu.text.MeasureFormat
import android.icu.util.LocaleData
import android.icu.util.MeasureUnit
import android.icu.util.ULocale
import androidx.annotation.StringRes
import com.voria.umsh.R
import java.util.Locale
import kotlin.math.roundToLong

/**
 * A number field's unit (P5-D19): the symbol drawn beside the box and the
 * name TalkBack says ("Frequency in kilohertz", never "in k H z"), from one
 * place. ICU names the units it knows; dBm and dB have no ICU unit, so
 * their names are strings of ours, as iOS's `SignalPresentation` keeps them.
 */
enum class FieldUnit(@field:StringRes val symbol: Int, private val spoken: Spoken) {
    Kilohertz(R.string.manage_unit_khz, Spoken.Icu { MeasureUnit.KILOHERTZ }),
    Dbm(R.string.manage_unit_dbm, Spoken.Named(R.string.unit_name_dbm)),
    Db(R.string.manage_unit_db, Spoken.Named(R.string.unit_name_db)),
    Meters(R.string.manage_unit_meters, Spoken.Icu { MeasureUnit.METER }),
    Feet(R.string.manage_unit_feet, Spoken.Icu { MeasureUnit.FOOT }),
    Degrees(R.string.manage_unit_degrees, Spoken.Icu { MeasureUnit.DEGREE }),
    Bits(R.string.manage_unit_bits, Spoken.Icu { MeasureUnit.BIT }),
    ;

    /** Where the spoken name comes from: ICU's wide unit name, or a string of ours. */
    sealed interface Spoken {
        class Icu(val unit: () -> MeasureUnit) : Spoken

        class Named(@field:StringRes val name: Int) : Spoken
    }

    /** Whether the name comes from a string of ours rather than ICU. */
    val namedByApp: Boolean get() = spoken is Spoken.Named

    /**
     * The name TalkBack says after a field's title: "kilohertz", "feet",
     * "decibel-milliwatts", in the app's language ([wordsLocale]), so it
     * matches the title around it.
     */
    fun spokenName(resources: Resources): String = when (val source = spoken) {
        is Spoken.Named -> resources.getString(source.name)
        is Spoken.Icu -> MeasureFormat.getInstance(ULocale.forLocale(wordsLocale(resources)), MeasureFormat.FormatWidth.WIDE)
            .getUnitDisplayName(source.unit())
    }

    companion object {
        /**
         * A height in the reader's measurement system (P5-D13): feet where
         * the locale (or the person's own regional preference) uses US or
         * UK units, meters elsewhere. The device keeps meters whatever is
         * shown.
         */
        fun height(locale: Locale): FieldUnit = if (Lengths.imperial(locale)) Feet else Meters
    }
}

/**
 * Lengths in the reader's measurement system, for things a device or a
 * location cell measures in meters. Shown values convert; a stored value is
 * written back only when the person typed one (`NumberBox`), so a
 * conversion never rounds what the device holds.
 */
object Lengths {
    const val METERS_PER_FOOT = 0.3048
    private const val METERS_PER_MILE = 1_609.344
    private const val METERS_PER_INCH = 0.0254

    /**
     * Whether [locale] counts lengths in feet and miles: a measurement
     * system the person chose (the locale's `ms` keyword, as a regional
     * preference sets it) first, else ICU's for the region (US and UK).
     */
    fun imperial(locale: Locale): Boolean = when (locale.getUnicodeLocaleType("ms")) {
        "metric" -> false
        "ussystem", "uksystem" -> true
        else -> LocaleData.getMeasurementSystem(ULocale.forLocale(locale)) != LocaleData.MeasurementSystem.SI
    }

    /** Whole meters as whole [unit]s, for showing a stored height. */
    fun shown(meters: Long, unit: FieldUnit?): Long =
        if (unit == FieldUnit.Feet) (meters / METERS_PER_FOOT).roundToLong() else meters

    /** Whole [unit]s typed as whole meters, for storing; the device keeps meters. */
    fun stored(value: Long, unit: FieldUnit?): Long =
        if (unit == FieldUnit.Feet) (value * METERS_PER_FOOT).roundToLong() else value

    /**
     * A length in whichever unit keeps it readable: kilometers, meters or
     * centimeters, or miles, feet or inches when [imperial].
     */
    fun readable(meters: Double, imperial: Boolean): Pair<Double, MeasureUnitKind> = if (imperial) {
        when {
            meters >= METERS_PER_MILE -> meters / METERS_PER_MILE to MeasureUnitKind.Mile
            meters >= METERS_PER_FOOT -> meters / METERS_PER_FOOT to MeasureUnitKind.Foot
            else -> meters / METERS_PER_INCH to MeasureUnitKind.Inch
        }
    } else {
        when {
            meters >= 1_000 -> meters / 1_000 to MeasureUnitKind.Kilometer
            meters >= 1 -> meters to MeasureUnitKind.Meter
            else -> meters * 100 to MeasureUnitKind.Centimeter
        }
    }

    /** The lengths [readable] picks between, named apart from ICU so the rule is testable off the device. */
    enum class MeasureUnitKind(val icu: () -> MeasureUnit) {
        Kilometer({ MeasureUnit.KILOMETER }),
        Meter({ MeasureUnit.METER }),
        Centimeter({ MeasureUnit.CENTIMETER }),
        Mile({ MeasureUnit.MILE }),
        Foot({ MeasureUnit.FOOT }),
        Inch({ MeasureUnit.INCH }),
    }
}
