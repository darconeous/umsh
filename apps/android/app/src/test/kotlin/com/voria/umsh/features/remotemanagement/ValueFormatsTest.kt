package com.voria.umsh.features.remotemanagement

import com.voria.umsh.features.remotemanagement.ValueFormats.UptimeUnit
import org.junit.Assert.assertEquals
import org.junit.Test

/** The arithmetic under the management pages' values; the ICU formatting is the platform's. */
class ValueFormatsTest {
    @Test
    fun uptimeIsItsTwoLargestUnitsThatAreNotZero() {
        assertEquals(listOf(0L to UptimeUnit.Seconds), ValueFormats.uptimeParts(0))
        assertEquals(listOf(59L to UptimeUnit.Seconds), ValueFormats.uptimeParts(59))
        assertEquals(listOf(1L to UptimeUnit.Minutes, 1L to UptimeUnit.Seconds), ValueFormats.uptimeParts(61))
        // An empty unit between two is skipped, and nothing past the second is kept.
        assertEquals(listOf(1L to UptimeUnit.Days, 5L to UptimeUnit.Hours), ValueFormats.uptimeParts(86_400 + 5 * 3_600 + 7 * 60 + 9))
        assertEquals(listOf(2L to UptimeUnit.Days, 30L to UptimeUnit.Seconds), ValueFormats.uptimeParts(2 * 86_400 + 30))
        assertEquals(listOf(0L to UptimeUnit.Seconds), ValueFormats.uptimeParts(-5))
    }

    @Test
    fun uptimeCountsOnFromTheRead() {
        assertEquals(100L, ValueFormats.elapsedUptime(100, readAtMs = 10_000, nowMs = 10_000))
        assertEquals(103L, ValueFormats.elapsedUptime(100, readAtMs = 10_000, nowMs = 13_999))
        // A phone clock that jumps back never counts below the read.
        assertEquals(100L, ValueFormats.elapsedUptime(100, readAtMs = 10_000, nowMs = 1_000))
        // The sum saturates at the counter's top rather than wrapping.
        assertEquals(UInt.MAX_VALUE.toLong(), ValueFormats.elapsedUptime(UInt.MAX_VALUE.toLong() - 1, readAtMs = 0, nowMs = 60_000))
    }

    @Test
    fun dutyIsAFractionOfFullScale() {
        assertEquals(0.0, ValueFormats.dutyFraction(0), 0.0)
        assertEquals(1.0, ValueFormats.dutyFraction(65_535), 0.0)
        assertEquals(0.1, ValueFormats.dutyFraction(6_554), 0.0001)
    }

    @Test
    fun utcOffsetsAreSignedHoursAndMinutes() {
        assertEquals("UTC\u221207:00", ValueFormats.utcOffset(-420, java.util.Locale.US))
        assertEquals("UTC+05:30", ValueFormats.utcOffset(330, java.util.Locale.US))
        assertEquals("UTC+00:00", ValueFormats.utcOffset(0, java.util.Locale.US))
        assertEquals("UTC\u221209:30", ValueFormats.utcOffset(-570, java.util.Locale.US))
    }

    @Test
    fun driftIsTheDevicesClockLessWhenItWasRead() {
        // Read at 10.000 s while the device said 22 s: twelve seconds ahead, now and later.
        assertEquals(12L, ValueFormats.driftSeconds(epochSeconds = 22, readAtMs = 10_000))
        assertEquals(-3L, ValueFormats.driftSeconds(epochSeconds = 7, readAtMs = 10_000))
        assertEquals(0L, ValueFormats.driftSeconds(epochSeconds = 10, readAtMs = 10_400))
        // Under two seconds the clocks agree (iOS `driftSummary`).
        assertEquals(false, ValueFormats.showsDrift(1))
        assertEquals(false, ValueFormats.showsDrift(-1))
        assertEquals(true, ValueFormats.showsDrift(2))
        assertEquals(true, ValueFormats.showsDrift(-2))
        // The clock carried forward from its read.
        assertEquals(25_000L, ValueFormats.deviceTimeMs(epochSeconds = 22, readAtMs = 10_000, nowMs = 13_000))
    }

    @Test
    fun intervalsAreTheirLargestWholeUnit() {
        assertEquals(0L to ValueFormats.IntervalUnit.Off, ValueFormats.intervalParts(0))
        assertEquals(1L to ValueFormats.IntervalUnit.Hours, ValueFormats.intervalParts(3_600))
        assertEquals(4L to ValueFormats.IntervalUnit.Hours, ValueFormats.intervalParts(14_400))
        assertEquals(20L to ValueFormats.IntervalUnit.Minutes, ValueFormats.intervalParts(1_200))
        assertEquals(90L to ValueFormats.IntervalUnit.Minutes, ValueFormats.intervalParts(5_400))
        assertEquals(45L to ValueFormats.IntervalUnit.Seconds, ValueFormats.intervalParts(45))
    }
}
