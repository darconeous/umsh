package com.voria.umsh.features.settings

import com.voria.umsh.services.mobilecore.CoreLimits
import androidx.compose.runtime.saveable.SaverScope
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/** When Routing asks before keeping a reach (`settings.svg` 4), against the core's own limits. */
class ReachWarningTest {
    private val limits = CoreLimits.record
    private val messages = limits.recommendedFloodHops.toInt()
    private val beacons = limits.recommendedBeaconFloodHops.toInt()

    @Test
    fun crossingTheRecommendationFromAtOrBelowAsks() {
        assertEquals(ReachWarning(ReachKind.Messages, messages), ReachWarning.after(ReachKind.Messages, messages, messages + 1, messages))
        assertEquals(ReachWarning(ReachKind.Messages, 1), ReachWarning.after(ReachKind.Messages, 1, limits.maxFloodHops.toInt(), 1))
        assertEquals(ReachWarning(ReachKind.Beacons, beacons), ReachWarning.after(ReachKind.Beacons, beacons, beacons + 1, beacons))
        assertEquals(ReachWarning(ReachKind.Beacons, 0), ReachWarning.after(ReachKind.Beacons, 0, beacons + 1, 0))
    }

    @Test
    fun movingAboveIt_belowIt_orToItAsksNothing() {
        assertNull(ReachWarning.after(ReachKind.Messages, messages + 1, messages + 2, messages + 1))
        assertNull(ReachWarning.after(ReachKind.Messages, messages + 2, messages, messages + 2))
        assertNull(ReachWarning.after(ReachKind.Messages, 1, messages, 1))
        assertNull(ReachWarning.after(ReachKind.Beacons, beacons + 1, beacons + 2, beacons + 1))
        assertNull(ReachWarning.after(ReachKind.Beacons, 0, beacons, 0))
    }

    /** Each threshold is its own: a beacon reach between the two asks, a message reach there does not. */
    @Test
    fun eachReachHasItsOwnThreshold() {
        assertEquals(5, beacons)
        assertEquals(true, messages > beacons)
        assertEquals(ReachWarning(ReachKind.Beacons, beacons), ReachWarning.after(ReachKind.Beacons, beacons, messages, beacons))
        assertNull(ReachWarning.after(ReachKind.Messages, beacons, messages, beacons))
    }

    @Test
    fun theMenusOfferTheCoresRange() {
        assertEquals(1..limits.maxFloodHops.toInt(), ReachKind.Messages.choices(limits))
        assertEquals(0..limits.maxFloodHops.toInt(), ReachKind.Beacons.choices(limits))
    }

    /** A reach never chosen goes back to following the core's recommendation. */
    @Test
    fun aReachNeverChosenIsPutBackAsNone() {
        assertEquals(ReachWarning(ReachKind.Messages, null), ReachWarning.after(ReachKind.Messages, messages, messages + 1, null))
        assertEquals(ReachWarning(ReachKind.Beacons, null), ReachWarning.after(ReachKind.Beacons, beacons, beacons + 1, null))
    }

    @Test
    fun theQuestionSurvivesSavingWithOrWithoutAStoredReach() {
        val scope = SaverScope { true }
        listOf(ReachWarning(ReachKind.Messages, 3), ReachWarning(ReachKind.Beacons, null)).forEach { warning ->
            val saved = with(ReachWarning.StateSaver) { scope.save(warning) }!!
            assertEquals(warning, ReachWarning.StateSaver.restore(saved))
        }
    }
}
