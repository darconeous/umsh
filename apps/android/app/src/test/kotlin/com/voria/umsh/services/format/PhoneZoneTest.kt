package com.voria.umsh.services.format

import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset
import org.junit.Assert.assertEquals
import org.junit.Assume.assumeTrue
import org.junit.Test

class PhoneZoneTest {
    private val summer = Instant.parse("2026-07-01T12:00:00Z")

    /** A zone the system's database has gives its own rule, with its changes. */
    @Test
    fun aKnownZoneIsItsRule() {
        val rule = PhoneZone.rule(ZoneId.of("America/Los_Angeles"), summer)
        // The host's database (`/usr/share/zoneinfo`) stands in for Android's.
        assumeTrue("no zone database on this host", rule != "<-07>7")
        assertEquals("PST8PDT,M3.2.0,M11.1.0", rule)
    }

    /** A zone the database lacks keeps the offset the phone has now. */
    @Test
    fun anUnknownZoneIsItsOffsetNow() {
        assertEquals("<+0530>-5:30", PhoneZone.rule(ZoneOffset.ofHoursMinutes(5, 30), summer))
        assertEquals("UTC0", PhoneZone.rule(ZoneOffset.UTC, summer))
    }
}
