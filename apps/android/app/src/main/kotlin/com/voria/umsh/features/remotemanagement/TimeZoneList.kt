package com.voria.umsh.features.remotemanagement

import com.voria.umsh.core.ruleOffsetMin
import com.voria.umsh.core.zoneRule
import java.text.Collator
import java.text.Normalizer
import java.time.Instant
import java.time.ZoneId
import java.time.format.TextStyle
import java.util.Locale
import java.util.TimeZone

/**
 * A time zone a device can be given, as the list shows it (iOS
 * `DeviceTimeZone`): what this phone calls it, the rule the device keeps,
 * the offset that rule keeps now, and the cities that keep it.
 */
data class DeviceTimeZone(val name: String, val rule: String, val offsetMinutes: Int, val cities: List<String>) {
    /** Whether [query] is in the name or a city, ignoring case and accents. */
    fun matches(query: String, locale: Locale): Boolean {
        val wanted = TimeZoneList.folded(query, locale)
        return TimeZoneList.folded(name, locale).contains(wanted) || cities.any { TimeZoneList.folded(it, locale).contains(wanted) }
    }
}

/** Every zone this phone knows that a device accepts (§2.5, iOS `DeviceTimeZone.all`). */
object TimeZoneList {
    /**
     * The zones in this phone's database, west to east by the offset each
     * keeps at [now], from the core's rules ([zoneRule], [ruleOffsetMin]).
     * Reads the zone database: off the main thread.
     */
    fun all(locale: Locale, now: Instant = Instant.now()): List<DeviceTimeZone> = build(
        identifiers = ZoneId.getAvailableZoneIds() + "UTC",
        now = now,
        locale = locale,
        rule = ::zoneRule,
        offsetMinutes = { rule, seconds -> ruleOffsetMin(rule, seconds)?.toInt() },
        name = { id, generic -> name(id, generic, locale) },
    )

    /**
     * Cities that keep the same rule under the same name share a row: the
     * device holds the rule alone, so it could not tell them apart. A zone
     * that never changes is named for the time it keeps (Arizona is on
     * Mountain Standard Time, not Mountain Time).
     */
    fun build(
        identifiers: Collection<String>,
        now: Instant,
        locale: Locale,
        rule: (String) -> String?,
        offsetMinutes: (String, Long) -> Int?,
        name: (String, Boolean) -> String?,
    ): List<DeviceTimeZone> {
        val cities = LinkedHashMap<Pair<String, String>, MutableSet<String>>()
        for (identifier in identifiers.toSet()) {
            val zone = try {
                ZoneId.of(identifier)
            } catch (_: Exception) {
                continue
            }
            val kept = rule(identifier) ?: continue
            val generic = zone.rules.nextTransition(now) != null
            val label = name(identifier, generic) ?: continue
            // "America/Argentina/Buenos_Aires" is Buenos Aires; "UTC" and
            // "Etc/GMT+5" are no city at all.
            val parts = identifier.split('/')
            val city = if (parts.size > 1 && parts.first() != "Etc") parts.last().replace('_', ' ') else null
            val set = cities.getOrPut(label to kept) { HashSet() }
            city?.let(set::add)
        }
        val collator = Collator.getInstance(locale)
        return cities.mapNotNull { (key, names) ->
            offsetMinutes(key.second, now.epochSecond)?.let { offset ->
                DeviceTimeZone(key.first, key.second, offset, names.sortedWith(collator))
            }
        }.sortedWith(compareBy<DeviceTimeZone> { it.offsetMinutes }.thenComparator { a, b -> collator.compare(a.name, b.name) })
    }

    /** What this phone calls a zone: "Pacific Time", or "Mountain Standard Time" for one that never changes. */
    private fun name(identifier: String, generic: Boolean, locale: Locale): String? = try {
        if (generic) {
            ZoneId.of(identifier).getDisplayName(TextStyle.FULL, locale)
        } else {
            TimeZone.getTimeZone(identifier).getDisplayName(false, TimeZone.LONG, locale)
        }
    } catch (_: Exception) {
        null
    }

    /** [text] for searching: no accents, lowercase. */
    fun folded(text: String, locale: Locale): String =
        Normalizer.normalize(text, Normalizer.Form.NFD).replace(MARKS, "").lowercase(locale)

    private val MARKS = Regex("\\p{M}+")
}
