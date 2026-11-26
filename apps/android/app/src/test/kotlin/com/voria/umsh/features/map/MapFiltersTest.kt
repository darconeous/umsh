package com.voria.umsh.features.map

import com.voria.umsh.features.map.MapFixtures.DAY
import com.voria.umsh.features.map.MapFixtures.HOUR
import com.voria.umsh.features.map.MapFixtures.NOW
import com.voria.umsh.features.map.MapFixtures.own
import com.voria.umsh.features.map.MapFixtures.peer
import com.voria.umsh.features.map.MapFixtures.reported
import com.voria.umsh.models.Capabilities
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** The map's filters and how a focus widens them, as iOS `MapNodeModels` has them. */
class MapFiltersTest {
    private val favorite = own(peer("Maya", favorite = true))
    private val saved = own(peer("Tallac"), capabilities = Capabilities.REPEATER)
    private val unsaved = own(peer("Sam", saved = false), heardAsOf = NOW - 3 * DAY)
    private val neighbor = reported(peer("Spencer"))

    @Test
    fun showTiers() {
        val favorites = MapFilters(tier = MapTier.Favorites, recency = MapRecency.AnyTime)
        val savedOnly = MapFilters(tier = MapTier.Saved, recency = MapRecency.AnyTime)
        val all = MapFilters(recency = MapRecency.AnyTime)
        assertEquals(listOf(favorite), listOf(favorite, saved, unsaved, neighbor).filter { favorites.passes(it, NOW) })
        assertEquals(listOf(favorite, saved), listOf(favorite, saved, unsaved, neighbor).filter { savedOnly.passes(it, NOW) })
        // A hint-only neighbor is in All alone.
        assertEquals(4, listOf(favorite, saved, unsaved, neighbor).count { all.passes(it, NOW) })
    }

    @Test
    fun heardWindows() {
        val heard = { ago: Long? -> own(peer("x"), heardAsOf = ago?.let { NOW - it }) }
        assertTrue(MapRecency.Hour.admits(NOW - HOUR, NOW))
        assertFalse(MapRecency.Hour.admits(NOW - HOUR - 1, NOW))
        assertTrue(MapFilters().passes(heard(DAY), NOW))
        assertFalse(MapFilters().passes(heard(DAY + 1), NOW))
        assertTrue(MapFilters(recency = MapRecency.Week).passes(heard(7 * DAY), NOW))
        // A node never heard passes only Any time.
        MapRecency.entries.forEach { recency ->
            assertEquals(recency == MapRecency.AnyTime, MapFilters(recency = recency).passes(heard(null), NOW))
        }
    }

    @Test
    fun capabilitiesAreAnyOf() {
        val repeaters = MapFilters(capabilities = Capabilities.REPEATER, recency = MapRecency.AnyTime)
        assertTrue(repeaters.passes(saved, NOW))
        assertTrue(repeaters.passes(neighbor, NOW))
        assertFalse(repeaters.passes(favorite, NOW))
        val either = repeaters.toggling(Capabilities.TEXT_MESSAGES)
        assertTrue(either.passes(favorite, NOW))
        assertEquals(Capabilities.TEXT_MESSAGES, either.toggling(Capabilities.REPEATER).capabilities)
    }

    @Test
    fun filteredIgnoresTheDefaultRecency() {
        assertFalse(MapFilters().isFiltered)
        assertTrue(MapFilters(recency = MapRecency.Hour).isFiltered)
        assertTrue(MapFilters(tier = MapTier.Saved).isFiltered)
        assertTrue(MapFilters(capabilities = Capabilities.COAP).isFiltered)
    }

    @Test
    fun revealWidensOnlyAsFarAsNeeded() {
        val narrow = MapFilters(tier = MapTier.Favorites, capabilities = Capabilities.COAP, recency = MapRecency.Hour)
        // A saved node heard three hours ago with the repeater bit: Saved, plus Repeater, Past day.
        val widened = narrow.revealing(own(peer("t"), heardAsOf = NOW - 3 * HOUR, capabilities = Capabilities.REPEATER), NOW)
        assertEquals(MapFilters(MapTier.Saved, Capabilities.COAP or Capabilities.REPEATER, MapRecency.Day), widened)
        // An unsaved node: All. One offering nothing named: the capability filter clears.
        val bare = narrow.revealing(own(peer("u", saved = false), capabilities = 0x40), NOW)
        assertEquals(MapTier.All, bare.tier)
        assertEquals(0, bare.capabilities)
        // Never heard: Any time.
        assertEquals(MapRecency.AnyTime, narrow.revealing(own(peer("v"), heardAsOf = null), NOW).recency)
        // Already shown: nothing changes.
        assertEquals(MapFilters(), MapFilters().revealing(favorite, NOW))
        // Favorites widens to Saved before All.
        assertEquals(MapTier.Saved, MapTier.Favorites.widened(saved.peer))
    }

    @Test
    fun storedNamesAreIosRawValues() {
        assertEquals(listOf("all", "saved", "favorites"), MapTier.entries.map { it.stored })
        assertEquals(listOf("hour", "day", "week", "any"), MapRecency.entries.map { it.stored })
        assertEquals(MapRecency.Day, MapRecency.stored(null))
        assertEquals(MapTier.All, MapTier.stored("bogus"))
    }
}
