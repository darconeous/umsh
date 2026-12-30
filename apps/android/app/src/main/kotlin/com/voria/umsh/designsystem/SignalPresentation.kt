package com.voria.umsh.designsystem

import android.icu.number.NumberFormatter
import android.icu.number.Precision
import android.icu.text.NumberFormat
import android.icu.text.PluralRules
import android.icu.util.ULocale
import android.content.res.Resources
import com.voria.umsh.R
import java.util.Locale
import kotlin.math.roundToInt

/**
 * Radio readings in words (Part E 4): strength in dBm, signal-to-noise in
 * dB with one decimal, through the locale's number format, and the two
 * together as one format string: "−97 dBm · SNR 6.5 dB". Each has a
 * spoken twin in words for TalkBack, which spells the symbols out
 * ("d B m") (P5-D19): "−97 decibel-milliwatts, signal-to-noise ratio 6.5
 * decibels".
 */
object SignalPresentation {
    /** Strength and signal-to-noise, whichever is known; null when neither is. */
    fun readingText(resources: Resources, rssiDbm: Int?, snrCentibels: Int?, locale: Locale): String? =
        reading(resources, rssiDbm, snrCentibels?.let { it / 10.0 }, locale)

    /** Strength alone, for a reading drawn on two lines: "−97 dBm". */
    fun rssiText(resources: Resources, rssiDbm: Int, locale: Locale): String =
        resources.getString(R.string.signal_dbm, integer(rssiDbm, locale))

    /** Signal-to-noise alone, the reading's second line: "SNR 6.5 dB". */
    fun snrText(resources: Resources, snrCentibels: Int, locale: Locale): String =
        resources.getString(R.string.signal_snr, decibels(snrCentibels / 10.0, locale))

    /** A level in whole decibels, such as a receive gain: "23 dB". */
    fun dbText(resources: Resources, db: Int, locale: Locale): String =
        resources.getString(R.string.signal_db, integer(db, locale))

    /**
     * [readingText] for a Peer Repeaters listing, whose signal-to-noise comes in
     * quarter-decibel steps rather than a ping's centibels.
     */
    fun readingTextQuarterDb(resources: Resources, rssiDbm: Int?, snrQuarterDb: Int?, locale: Locale): String? =
        reading(resources, rssiDbm, snrQuarterDb?.let { it / 4.0 }, locale)

    /** [readingText] in words. */
    fun readingSpoken(resources: Resources, rssiDbm: Int?, snrCentibels: Int?, locale: Locale): String? =
        spokenReading(resources, rssiDbm, snrCentibels?.let { it / 10.0 }, locale)

    /** [readingTextQuarterDb] in words. */
    fun readingSpokenQuarterDb(resources: Resources, rssiDbm: Int?, snrQuarterDb: Int?, locale: Locale): String? =
        spokenReading(resources, rssiDbm, snrQuarterDb?.let { it / 4.0 }, locale)

    /**
     * A strength in words: "−97 decibel-milliwatts". A plural form is the
     * number's size's, not its sign's; Android 12 picks "other" for −1.
     */
    fun dbmSpoken(resources: Resources, dbm: Int, locale: Locale): String =
        resources.getQuantityString(R.plurals.unit_value_dbm, kotlin.math.abs(dbm), integer(dbm, locale))

    /** A level in decibels in words, with [fractionDigits] decimals as it is drawn: "6.5 decibels". */
    fun dbSpoken(resources: Resources, db: Double, fractionDigits: Int, locale: Locale): String {
        val text = NumberFormat.getNumberInstance(ULocale.forLocale(locale)).apply {
            minimumFractionDigits = fractionDigits
            maximumFractionDigits = fractionDigits
        }.format(db)
        return resources.getQuantityString(R.plurals.unit_value_db, quantity(db, fractionDigits, locale), text)
    }

    /**
     * The whole number whose plural form is the form of [value] as drawn
     * with [fractionDigits] decimals: Android picks a plural by a whole
     * number, and "1.0" takes another form than "1" in many languages
     * (English "1.0 decibels").
     */
    internal fun quantity(value: Double, fractionDigits: Int, locale: Locale): Int {
        if (fractionDigits == 0) return kotlin.math.abs(value).roundToInt()
        val rules = PluralRules.forLocale(ULocale.forLocale(locale))
        val drawn = NumberFormatter.withLocale(locale).precision(Precision.fixedFraction(fractionDigits)).format(value)
        val form = rules.select(drawn)
        return (0..PLURAL_SEARCH).firstOrNull { rules.select(it.toDouble()) == form } ?: kotlin.math.abs(value).roundToInt()
    }

    private fun spokenReading(resources: Resources, rssiDbm: Int?, snrDecibels: Double?, locale: Locale): String? {
        val strength = rssiDbm?.let { dbmSpoken(resources, it, locale) }
        val noise = snrDecibels?.let { resources.getString(R.string.signal_snr_spoken, dbSpoken(resources, it, 1, locale)) }
        return when {
            strength != null && noise != null -> resources.getString(R.string.signal_reading_spoken, strength, noise)
            else -> strength ?: noise
        }
    }

    private fun reading(resources: Resources, rssiDbm: Int?, snrDecibels: Double?, locale: Locale): String? {
        val strength = rssiDbm?.let { resources.getString(R.string.signal_dbm, integer(it, locale)) }
        val noise = snrDecibels?.let { resources.getString(R.string.signal_snr, decibels(it, locale)) }
        return when {
            strength != null && noise != null -> resources.getString(R.string.signal_reading, strength, noise)
            else -> strength ?: noise
        }
    }

    /**
     * The reading as zero to four bars (iOS `SignalPresentation.bars`).
     * Signal-to-noise decides when it is known: at LoRa's spreading factors
     * a link decodes below the noise floor, so strength alone says little.
     */
    fun bars(rssiDbm: Int?, snrCentibels: Int?): Int? {
        if (snrCentibels != null) {
            val snr = snrCentibels / 10.0
            return when {
                snr >= 10 -> 4
                snr >= 5 -> 3
                snr >= 0 -> 2
                snr >= -7.5 -> 1
                else -> 0
            }
        }
        val rssi = rssiDbm ?: return null
        return when {
            rssi >= -90 -> 4
            rssi >= -100 -> 3
            rssi >= -110 -> 2
            rssi >= -120 -> 1
            else -> 0
        }
    }

    /** Far enough to meet every plural form's smallest whole number. */
    private const val PLURAL_SEARCH = 1_000

    private fun integer(value: Int, locale: Locale): String =
        NumberFormat.getIntegerInstance(ULocale.forLocale(locale)).format(value.toLong())

    private fun decibels(decibels: Double, locale: Locale): String =
        NumberFormat.getNumberInstance(ULocale.forLocale(locale)).apply {
            minimumFractionDigits = 1
            maximumFractionDigits = 1
        }.format(decibels)
}
