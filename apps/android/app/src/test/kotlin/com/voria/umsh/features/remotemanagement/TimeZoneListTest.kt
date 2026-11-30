package com.voria.umsh.features.remotemanagement

import com.voria.umsh.core.zoneRule
import com.voria.umsh.designsystem.ListJoin
import java.time.Instant
import java.util.Locale
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The time zone list (iOS `DeviceTimeZone.all`): grouped by name and rule, west to east, searchable. */
class TimeZoneListTest {
    /** A summer instant, so daylight saving is in effect north of the equator. */
    private val july = Instant.parse("2026-07-01T12:00:00Z")

    @Test
    fun citiesKeepingOneRuleUnderOneNameShareARow() {
        val zones = TimeZoneList.build(
            identifiers = listOf("America/Los_Angeles", "America/Tijuana", "America/Phoenix", "America/Denver", "UTC"),
            now = july,
            locale = Locale.US,
            rule = { id -> RULES[id] },
            offsetMinutes = { rule, _ -> OFFSETS[rule] },
            name = { id, generic -> if (generic) GENERIC[id] else STANDARD[id] },
            cityNames = NO_CITIES,
            join = JOIN,
        )
        // Equal offsets by name.
        assertEquals(listOf("Mountain Standard Time", "Pacific Time", "Mountain Time", "Coordinated Universal Time"), zones.map { it.name })
        assertEquals(listOf("Los Angeles", "Tijuana"), zones[1].cities)
        assertEquals("Los Angeles + Tijuana", zones[1].citiesText)
        // UTC is no city at all.
        assertEquals(emptyList<String>(), zones[3].cities)
        assertEquals(null, zones[3].citiesText)
        // West to east by the offset each keeps now.
        assertEquals(listOf(-420, -420, -360, 0), zones.map { it.offsetMinutes })
    }

    @Test
    fun aZoneTheCoreHasNoRuleForIsLeftOut() {
        val zones = TimeZoneList.build(
            identifiers = listOf("America/Los_Angeles", "Etc/Unknown"),
            now = july,
            locale = Locale.US,
            rule = { id -> RULES[id] },
            offsetMinutes = { rule, _ -> OFFSETS[rule] },
            name = { id, _ -> GENERIC[id] ?: id },
            cityNames = NO_CITIES,
            join = JOIN,
        )
        assertEquals(listOf("Pacific Time"), zones.map { it.name })
    }

    @Test
    fun citiesAreInTheReadersLanguageAndSortedThereWithTheIdentifierAsFallback() {
        val zones = TimeZoneList.build(
            identifiers = listOf("Europe/Vienna", "Europe/Berlin", "Europe/Busingen", "Etc/GMT-1"),
            now = july,
            locale = Locale.GERMAN,
            rule = { "CET-1CEST,M3.5.0,M10.5.0/3" },
            offsetMinutes = { _, _ -> 120 },
            name = { _, _ -> "Mitteleuropäische Zeit" },
            // The phone names two of them; Etc is never asked.
            cityNames = { id -> mapOf("Europe/Vienna" to "Wien", "Europe/Berlin" to "Berlin", "Etc/GMT-1" to "Nowhere")[id] },
            join = JOIN,
        )
        val zone = zones.single()
        assertEquals(listOf("Berlin", "Busingen", "Wien"), zone.cities)
        assertEquals("Berlin + Busingen + Wien", zone.citiesText)
        // Search reads the names shown.
        assertTrue(zone.matches("wien", Locale.GERMAN))
        assertFalse(zone.matches("vienna", Locale.GERMAN))
    }

    @Test
    fun theWholeListComesFromThePhonesZonesAndTheCoresRules() {
        val zones = TimeZoneList.all(Locale.US, july, join = JOIN, cities = NO_CITIES)
        val pacific = zones.first { it.rule == zoneRule("America/Los_Angeles") && "Los Angeles" in it.cities }
        assertEquals(-420, pacific.offsetMinutes)
        val arizona = zones.first { "Phoenix" in it.cities }
        assertFalse("Arizona keeps standard time all year", arizona.name == pacific.name)
        assertEquals(zones.sortedBy { it.offsetMinutes }.map { it.offsetMinutes }, zones.map { it.offsetMinutes })
        assertNotNull(zones.firstOrNull { it.cities.isEmpty() && it.offsetMinutes == 0 })
    }

    @Test
    fun searchIgnoresCaseAndAccents() {
        val zone = DeviceTimeZone("Central European Time", "CET-1CEST,M3.5.0,M10.5.0/3", 120, listOf("Zürich", "Paris"))
        assertTrue(zone.matches("zurich", Locale.US))
        assertTrue(zone.matches("PARIS", Locale.US))
        assertTrue(zone.matches("european", Locale.US))
        assertFalse(zone.matches("tokyo", Locale.US))
    }

    private companion object {
        /** The phone names no city: every name comes from the identifier. */
        val NO_CITIES = CityNames { null }

        /** A separator no language uses, so a test sees the join was asked. */
        val JOIN = ListJoin { it.joinToString(" + ") }

        const val PACIFIC = "PST8PDT,M3.2.0,M11.1.0"
        const val ARIZONA = "MST7"
        const val MOUNTAIN = "MST7MDT,M3.2.0,M11.1.0"
        const val UTC = "UTC0"
        val RULES = mapOf(
            "America/Los_Angeles" to PACIFIC,
            "America/Tijuana" to PACIFIC,
            "America/Phoenix" to ARIZONA,
            "America/Denver" to MOUNTAIN,
            "UTC" to UTC,
        )
        val OFFSETS = mapOf(PACIFIC to -420, ARIZONA to -420, MOUNTAIN to -360, UTC to 0)
        val GENERIC = mapOf(
            "America/Los_Angeles" to "Pacific Time",
            "America/Tijuana" to "Pacific Time",
            "America/Denver" to "Mountain Time",
        )
        val STANDARD = mapOf("America/Phoenix" to "Mountain Standard Time", "UTC" to "Coordinated Universal Time")
    }
}
