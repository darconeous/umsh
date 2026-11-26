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

    @Test
    fun wifiChannelsFollowEachBand() {
        assertEquals(1, ValueFormats.wifiChannel(2412))
        assertEquals(6, ValueFormats.wifiChannel(2437))
        assertEquals(13, ValueFormats.wifiChannel(2472))
        assertEquals(14, ValueFormats.wifiChannel(2484))
        assertEquals(36, ValueFormats.wifiChannel(5180))
        assertEquals(165, ValueFormats.wifiChannel(5825))
        assertEquals(1, ValueFormats.wifiChannel(5955))
        assertEquals(233, ValueFormats.wifiChannel(7115))
        // Off the grid, or between bands: no channel.
        assertEquals(null, ValueFormats.wifiChannel(2413))
        assertEquals(null, ValueFormats.wifiChannel(3000))
    }

    @Test
    fun ipv6IsWrittenAsRfc5952Says() {
        fun v6(vararg groups: Int) = ByteArray(16).also { bytes ->
            groups.forEachIndexed { index, group ->
                bytes[index * 2] = (group shr 8).toByte()
                bytes[index * 2 + 1] = group.toByte()
            }
        }
        assertEquals("fd7a:115c::37", ValueFormats.ipText(v6(0xfd7a, 0x115c, 0, 0, 0, 0, 0, 0x37)))
        assertEquals("::", ValueFormats.ipText(v6()))
        assertEquals("::1", ValueFormats.ipText(v6(0, 0, 0, 0, 0, 0, 0, 1)))
        assertEquals("fe80::", ValueFormats.ipText(v6(0xfe80)))
        // A lone zero group is not compressed; leading zeros go; lowercase.
        assertEquals("2001:db8:0:1:1:1:1:1", ValueFormats.ipText(v6(0x2001, 0x0db8, 0, 1, 1, 1, 1, 1)))
        // The longest run wins; on a tie, the first.
        assertEquals("2001:0:0:1::1", ValueFormats.ipText(v6(0x2001, 0, 0, 1, 0, 0, 0, 1)))
        assertEquals("2001:db8::1:0:0:1", ValueFormats.ipText(v6(0x2001, 0xdb8, 0, 0, 1, 0, 0, 1)))
        assertEquals("::ffff:192.0.2.1", ValueFormats.ipText(v6(0, 0, 0, 0, 0, 0xffff, 0xc000, 0x0201)))
        assertEquals("ABCD".lowercase(), ValueFormats.ipText(v6(0xabcd, 1, 1, 1, 1, 1, 1, 1)).substringBefore(':'))
    }

    @Test
    fun addressesAndOctetsAreWrittenAsANetworkStackWould() {
        assertEquals("192.168.4.37", ValueFormats.ipText(byteArrayOf(192.toByte(), 168.toByte(), 4, 37)))
        assertEquals("0102", ValueFormats.ipText(byteArrayOf(1, 2)))
        assertEquals("02:55:4d:53:48:01", ValueFormats.macText(byteArrayOf(2, 0x55, 0x4d, 0x53, 0x48, 1)))
        assertEquals(true, ValueFormats.isUnspecified(ByteArray(4)))
        val ssid = byteArrayOf(0, 0x7f, 0xff.toByte(), 0x41)
        assertEquals("007fff41", ValueFormats.hex(ssid))
        assertEquals(ssid.toList(), ValueFormats.octets(ValueFormats.hex(ssid)).toList())
        assertEquals(emptyList<Byte>(), ValueFormats.octets("").toList())
    }
}
