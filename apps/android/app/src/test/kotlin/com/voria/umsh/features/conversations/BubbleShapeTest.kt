package com.voria.umsh.features.conversations

import androidx.compose.ui.geometry.Size
import androidx.compose.ui.unit.Density
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * A run's tight corners sit on the run's side, named by start and end
 * rather than left and right, so they mirror right to left with the
 * layout (L-7); the mirroring itself is Compose's.
 */
class BubbleShapeTest {
    private val size = Size(200f, 80f)
    private val density = Density(1f)

    /** Top start, top end, bottom end, bottom start, in px at density 1. */
    private fun corners(outbound: Boolean): List<Float> {
        val shape = bubbleShape(outbound, first = false, last = false)
        return listOf(shape.topStart, shape.topEnd, shape.bottomEnd, shape.bottomStart).map { it.toPx(size, density) }
    }

    @Test
    fun mineJoinOnTheEndSide() {
        assertEquals(listOf(20f, 6f, 6f, 20f), corners(outbound = true))
    }

    @Test
    fun theirsJoinOnTheStartSide() {
        assertEquals(listOf(6f, 20f, 20f, 6f), corners(outbound = false))
    }
}
