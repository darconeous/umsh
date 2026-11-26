package com.voria.umsh.features.remotemanagement

import android.icu.number.NumberFormatter
import android.icu.number.Precision
import android.icu.text.MeasureFormat
import android.icu.text.NumberFormat
import android.icu.util.Measure
import android.icu.util.MeasureUnit
import android.icu.util.ULocale
import android.os.Build
import androidx.core.text.util.LocalePreferences
import java.util.Locale

/**
 * How the management pages write what a device reports (§2.5, §3.11):
 * through ICU, in the reader's digits and units, so no unit word is in a
 * string resource. The arithmetic is apart from the formatting
 * ([uptimeParts], [elapsedUptime], [dutyFraction]), so the JVM tests reach it.
 */
object ValueFormats {
    /** A duty figure's full scale: 65535 is the whole hour (or, as a limit, no limit). */
    const val DUTY_FULL_SCALE = 65_535

    /** A duty figure out of [DUTY_FULL_SCALE] as a fraction of one. */
    fun dutyFraction(value: Int): Double = value / DUTY_FULL_SCALE.toDouble()

    /** A duty figure as a percentage: two decimals below 1%, else at most one (Radio Detail's rule). */
    fun dutyCycle(value: Int, locale: Locale): String {
        val fraction = dutyFraction(value)
        val format = NumberFormat.getPercentInstance(locale).apply {
            maximumFractionDigits = if (fraction < 0.01) 2 else 1
        }
        return format.format(fraction)
    }

    /** The units an uptime is written in, largest first. */
    enum class UptimeUnit(val seconds: Long) { Days(86_400), Hours(3_600), Minutes(60), Seconds(1) }

    /**
     * An uptime as its two largest units that are not zero (iOS
     * `formattedUptime`, at most two units): "1 day, 5 hr"; "0 sec" for none.
     */
    fun uptimeParts(seconds: Long): List<Pair<Long, UptimeUnit>> {
        var left = seconds.coerceAtLeast(0)
        val parts = UptimeUnit.entries.mapNotNull { unit ->
            val count = left / unit.seconds
            left -= count * unit.seconds
            if (count > 0) count to unit else null
        }
        return parts.take(2).ifEmpty { listOf(0L to UptimeUnit.Seconds) }
    }

    /**
     * An uptime read as [readSeconds] at [readAtMs], carried forward to
     * [nowMs]: uptime advances a second per second, so this is as true as
     * the read was. Clamped at both ends: a phone clock that jumps back
     * never counts below the read, and the sum saturates rather than
     * wrapping into a device that looks freshly restarted.
     */
    fun elapsedUptime(readSeconds: Long, readAtMs: Long, nowMs: Long): Long {
        val since = ((nowMs - readAtMs) / 1_000).coerceAtLeast(0)
        return (readSeconds + since).coerceAtMost(UInt.MAX_VALUE.toLong())
    }

    fun uptime(seconds: Long, locale: Locale): String {
        val uLocale = ULocale.forLocale(locale)
        val measures = uptimeParts(seconds).map { (count, unit) ->
            Measure(
                count,
                when (unit) {
                    UptimeUnit.Days -> MeasureUnit.DAY
                    UptimeUnit.Hours -> MeasureUnit.HOUR
                    UptimeUnit.Minutes -> MeasureUnit.MINUTE
                    UptimeUnit.Seconds -> MeasureUnit.SECOND
                },
            )
        }
        return MeasureFormat.getInstance(uLocale, MeasureFormat.FormatWidth.SHORT).formatMeasures(*measures.toTypedArray())
    }

    /** A count, with the locale's grouping: "1,640". */
    fun integer(value: Long, locale: Locale): String = NumberFormat.getIntegerInstance(locale).format(value)

    /** "4.02 V", at [fractionDigits] decimals. */
    fun voltage(millivolts: Long, fractionDigits: Int, locale: Locale): String =
        measure(millivolts / 1_000.0, MeasureUnit.VOLT, fractionDigits, locale)

    /** A current, signed whichever way it flows: "+120 mA", "−38 mA". */
    fun current(milliamps: Long, locale: Locale): String =
        NumberFormatter.withLocale(locale)
            .unit(MeasureUnit.MILLIAMPERE)
            .unitWidth(NumberFormatter.UnitWidth.SHORT)
            .sign(NumberFormatter.SignDisplay.EXCEPT_ZERO)
            .format(milliamps)
            .toString()

    /**
     * A battery capacity: "1,640 mAh". ICU names the unit from API 33; before
     * that the count is the locale's and the symbol is the SI one, which
     * every locale writes the same.
     */
    fun capacity(milliampHours: Long, locale: Locale): String =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            NumberFormatter.withLocale(locale)
                .unit(MeasureUnit.forIdentifier("milliampere-hour"))
                .unitWidth(NumberFormatter.UnitWidth.SHORT)
                .format(milliampHours)
                .toString()
        } else {
            integer(milliampHours, locale) + "\u00A0mAh"
        }

    /** Ambient light: three decimals below one lux, else two. */
    fun lux(millilux: Long, locale: Locale): String {
        val lux = millilux / 1_000.0
        return measure(lux, MeasureUnit.LUX, if (lux < 1) 3 else 2, locale)
    }

    /** A height in whole meters: "1,204 m". */
    fun meters(meters: Long, locale: Locale): String =
        MeasureFormat.getInstance(ULocale.forLocale(locale), MeasureFormat.FormatWidth.SHORT, NumberFormat.getIntegerInstance(locale))
            .format(Measure(meters, MeasureUnit.METER))

    /** A coordinate to [digits] decimals (five unless said), with the degree sign: "44.05210°". */
    fun degrees(value: Double, locale: Locale, digits: Int = COORDINATE_DIGITS): String {
        val number = NumberFormat.getNumberInstance(locale).apply {
            minimumFractionDigits = digits
            maximumFractionDigits = digits
            isGroupingUsed = false
        }
        return MeasureFormat.getInstance(ULocale.forLocale(locale), MeasureFormat.FormatWidth.NARROW, number)
            .format(Measure(value, MeasureUnit.DEGREE))
    }

    /**
     * A temperature in [locale]'s unit, and, when that is not Celsius, the
     * Celsius figure to set beside it ([Temperature.celsius]).
     */
    fun temperature(tenthsKelvin: Int, locale: Locale): Temperature {
        val kelvin = tenthsKelvin / 10.0
        val celsius = kelvin - CELSIUS_OFFSET
        val celsiusText = measure(celsius, MeasureUnit.CELSIUS, 1, locale)
        return when (LocalePreferences.getTemperatureUnit(locale)) {
            LocalePreferences.TemperatureUnit.FAHRENHEIT ->
                Temperature(measure(celsius * 9 / 5 + 32, MeasureUnit.FAHRENHEIT, 1, locale), celsiusText)
            LocalePreferences.TemperatureUnit.KELVIN -> Temperature(measure(kelvin, MeasureUnit.KELVIN, 1, locale), celsiusText)
            else -> Temperature(celsiusText, null)
        }
    }

    /** A temperature as the reader's locale writes it, with Celsius beside it when that is another unit. */
    data class Temperature(val preferred: String, val celsius: String?)

    /** A LoRa bandwidth in kilohertz, to at most two decimals: "62.5 kHz", "125 kHz" (iOS `RadioValuePresentation`). */
    fun bandwidth(hertz: Long, locale: Locale): String =
        NumberFormatter.withLocale(locale)
            .unit(MeasureUnit.KILOHERTZ)
            .unitWidth(NumberFormatter.UnitWidth.SHORT)
            .precision(Precision.minMaxFraction(0, 2))
            .format(hertz / 1_000.0)
            .toString()

    /**
     * An offset in minutes east of UTC as "UTC−07:00" (iOS
     * `formattedUTCOffset`), with the locale's digits. "UTC" is the zone's
     * name, not a word, so it is not translated.
     */
    fun utcOffset(minutes: Int, locale: Locale): String {
        val digits = java.text.NumberFormat.getIntegerInstance(locale).apply {
            minimumIntegerDigits = 2
            isGroupingUsed = false
        }
        val magnitude = kotlin.math.abs(minutes)
        val sign = if (minutes < 0) "\u2212" else "+"
        return "UTC$sign${digits.format(magnitude / 60)}:${digits.format(magnitude % 60)}"
    }

    /**
     * How far a device's clock is from this phone's, in whole seconds: what
     * it said ([epochSeconds]) less when it was read ([readAtMs]), which
     * stays the same as both clocks run on. Positive is ahead.
     */
    fun driftSeconds(epochSeconds: Long, readAtMs: Long): Long = Math.round((epochSeconds * 1_000.0 - readAtMs) / 1_000.0)

    /** Whether a drift is worth saying: under two seconds the clocks agree (iOS `driftSummary`). */
    fun showsDrift(driftSeconds: Long): Boolean = kotlin.math.abs(driftSeconds) >= DRIFT_SHOWN_SECONDS

    /** A device's clock carried forward from its read: what it reads at [nowMs]. */
    fun deviceTimeMs(epochSeconds: Long, readAtMs: Long, nowMs: Long): Long = epochSeconds * 1_000 + (nowMs - readAtMs)

    /** An announcement interval's whole units: hours, else minutes, else seconds; zero is off. */
    enum class IntervalUnit { Off, Hours, Minutes, Seconds }

    fun intervalParts(seconds: Long): Pair<Long, IntervalUnit> = when {
        seconds <= 0 -> 0L to IntervalUnit.Off
        seconds % 3_600 == 0L -> seconds / 3_600 to IntervalUnit.Hours
        seconds % 60 == 0L -> seconds / 60 to IntervalUnit.Minutes
        else -> seconds to IntervalUnit.Seconds
    }

    private fun measure(value: Double, unit: MeasureUnit, fractionDigits: Int, locale: Locale): String =
        NumberFormatter.withLocale(locale)
            .unit(unit)
            .unitWidth(NumberFormatter.UnitWidth.SHORT)
            .precision(Precision.fixedFraction(fractionDigits))
            .format(value)
            .toString()

    private const val COORDINATE_DIGITS = 5
    private const val DRIFT_SHOWN_SECONDS = 2
    private const val CELSIUS_OFFSET = 273.15
}
