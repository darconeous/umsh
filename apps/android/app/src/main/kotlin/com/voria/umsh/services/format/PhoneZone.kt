package com.voria.umsh.services.format

import com.voria.umsh.core.phoneZoneRule
import java.time.Instant
import java.time.ZoneId

/**
 * This phone's time zone as a device holds one: a POSIX TZ rule, from the
 * zone's own rules in the system's database, else a fixed rule for the
 * offset the phone keeps now (the core's `phone_zone_rule`).
 */
object PhoneZone {
    fun rule(zone: ZoneId = ZoneId.systemDefault(), now: Instant = Instant.now()): String =
        phoneZoneRule(zone.id, (zone.rules.getOffset(now).totalSeconds / SECONDS_PER_MINUTE).toShort())

    private const val SECONDS_PER_MINUTE = 60
}
