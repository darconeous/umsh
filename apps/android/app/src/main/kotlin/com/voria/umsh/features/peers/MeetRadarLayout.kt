package com.voria.umsh.features.peers

import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import kotlin.math.abs
import kotlin.math.min

/**
 * Where devices sit on Add peer's radar (iOS `MeetRadarLayout`): each at
 * an angle drawn from its id, kept for as long as it stays listed, and
 * nearer the center the nearer it seems; and how large the radar is drawn.
 */
object MeetRadarLayout {
    /** The fewest degrees between two devices. */
    const val SEPARATION = 50.0

    /** The radar's largest diameter. */
    val LargestDiameter = 320.dp

    /** The radar's smallest diameter; past it, the page scrolls. */
    val SmallestDiameter = 180.dp

    /** The angle a device would take on an empty radar, in degrees from the positive x axis, clockwise. */
    fun preferredAngle(id: Long): Double {
        var x = id.toUInt() * 0x9E3779B1u
        x = x xor (x shr 15)
        x *= 0x85EBCA77u
        x = x xor (x shr 13)
        return x.toDouble() / UInt.MAX_VALUE.toDouble() * 360
    }

    /**
     * The angle nearest [id]'s preferred one that keeps [SEPARATION] clear
     * of [taken], or, on a radar too full for that, the one farthest from
     * its neighbors.
     */
    fun angle(id: Long, taken: Collection<Double>): Double {
        val preferred = preferredAngle(id)
        var best = preferred
        var bestClearance = -1.0
        for (step in 0 until 36) {
            val offset = ((step + 1) / 2) * 10.0 * (if (step % 2 == 0) 1 else -1)
            val candidate = normalized(preferred + offset)
            val clearance = taken.minOfOrNull { distance(candidate, it) } ?: 360.0
            if (clearance >= SEPARATION) return candidate
            if (clearance > bestClearance) {
                best = candidate
                bestClearance = clearance
            }
        }
        return best
    }

    /** How far out a device sits, as a fraction of the radar's radius: nearer the closer it seems. */
    fun radiusFraction(nearness: Int?): Double = when (nearness) {
        3 -> 0.56
        2 -> 0.65
        1 -> 0.74
        0 -> 0.83
        else -> 0.70
    }

    /**
     * The angles for [ids], in order: those in [previous] keep theirs, so
     * a device never moves while it stays listed, and each new one takes
     * the nearest free angle to its preferred one.
     */
    fun place(previous: Map<Long, Double>, ids: List<Long>): Map<Long, Double> {
        val placed = LinkedHashMap<Long, Double>()
        ids.forEach { id -> previous[id]?.let { placed[id] = it } }
        ids.forEach { id -> if (id !in placed) placed[id] = angle(id, placed.values) }
        return placed
    }

    /**
     * The radar's diameter on a page [viewportHeight] tall whose other
     * content ([othersHeight], the radar's own padding included) is
     * already measured: whatever height is left, between
     * [SmallestDiameter] and [LargestDiameter], and never wider than
     * [width]. Below the smallest, the page scrolls.
     */
    fun fittedDiameter(viewportHeight: Dp, othersHeight: Dp, width: Dp): Dp =
        minOf((viewportHeight - othersHeight).coerceIn(SmallestDiameter, LargestDiameter), width)

    private fun normalized(degrees: Double): Double {
        val remainder = degrees % 360
        return if (remainder < 0) remainder + 360 else remainder
    }

    private fun distance(a: Double, b: Double): Double {
        val difference = abs(a - b) % 360
        return min(difference, 360 - difference)
    }
}
