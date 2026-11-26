package com.voria.umsh.features.map

import com.voria.umsh.features.map.MapFixtures.own
import com.voria.umsh.features.map.MapFixtures.peer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/** Which empty state the list shows (`map.svg` 5–6), and none while it loads or has rows. */
class MapEmptyTest {
    private val node = own(peer("Maya"))

    @Test
    fun loadingOrRowsShowNoEmptyState() {
        assertNull(MapUiState().empty)
        assertNull(MapUiState(loading = false, rows = listOf(node), anyLocations = true).empty)
    }

    @Test
    fun noLocationsBeforeAnyFilter() {
        val filtered = MapFilters(MapTier.Favorites, 0, MapRecency.Hour)
        assertEquals(MapEmpty.NoLocations, MapUiState(loading = false, filters = filtered, anyLocations = false).empty)
    }

    @Test
    fun aChangedFilterIsNoMatchAndTheDefaultAloneIsNoRecent() {
        val filtered = MapFilters(MapTier.All, 0, MapRecency.Hour)
        assertEquals(MapEmpty.NoMatch, MapUiState(loading = false, filters = filtered, anyLocations = true).empty)
        assertEquals(MapEmpty.NoRecent, MapUiState(loading = false, filters = MapFilters.DEFAULT, anyLocations = true).empty)
    }
}
