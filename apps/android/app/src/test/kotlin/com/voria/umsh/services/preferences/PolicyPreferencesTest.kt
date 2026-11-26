package com.voria.umsh.services.preferences

import androidx.datastore.preferences.core.emptyPreferences
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.mutablePreferencesOf
import com.voria.umsh.core.mobileLimits
import org.junit.Assert.assertEquals
import org.junit.Test

/** The policy's hop and precision defaults and its hop ceiling are the core's. */
class PolicyPreferencesTest {
    private val limits = mobileLimits()

    @Test
    fun anUnsetPolicyTakesTheCoresRecommendations() {
        val record = PolicyPreferences.record(emptyPreferences())
        assertEquals(limits.recommendedFloodHops, record.floodHops)
        assertEquals(limits.recommendedBeaconFloodHops, record.beaconFloodHops)
        assertEquals(PolicyPreferences.defaultLocationPrecision, limits.defaultLocationPrecision.toInt())
    }

    @Test
    fun aStoredReachIsHeldToTheCoresMaximum() {
        val stored = mutablePreferencesOf(
            intPreferencesKey("policy.floodHops") to 99,
            intPreferencesKey("policy.beaconFloodHops") to -1,
        )
        val record = PolicyPreferences.record(stored)
        assertEquals(limits.maxFloodHops, record.floodHops)
        assertEquals("a stray value falls back to the default", limits.recommendedBeaconFloodHops, record.beaconFloodHops)
    }

    /** A reach set back to none follows the core's recommendation again (Routing's Cancel). */
    @Test
    fun forgettingAStoredReachFollowsTheCoreAgain() {
        val stored = mutablePreferencesOf()
        val editor = PolicyPreferences.Editor(stored)
        assertEquals(null, editor.storedFloodHops)
        editor.storedFloodHops = 12
        editor.storedBeaconFloodHops = 0
        assertEquals(12, editor.floodHops)
        assertEquals(0, editor.beaconFloodHops)
        editor.storedFloodHops = null
        editor.storedBeaconFloodHops = null
        assertEquals(emptyPreferences(), stored.toPreferences())
        assertEquals(limits.recommendedFloodHops.toInt(), editor.floodHops)
        assertEquals(limits.recommendedBeaconFloodHops.toInt(), editor.beaconFloodHops)
    }
}
