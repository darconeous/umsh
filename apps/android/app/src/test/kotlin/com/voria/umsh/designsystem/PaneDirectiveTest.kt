package com.voria.umsh.designsystem

import androidx.compose.material3.adaptive.HingeInfo
import androidx.compose.material3.adaptive.Posture
import androidx.compose.material3.adaptive.WindowAdaptiveInfo
import androidx.compose.ui.geometry.Rect
import androidx.window.core.layout.WindowSizeClass
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** The one pane directive (D24, D25): the height rule and the hinge between the panes. */
class PaneDirectiveTest {
    private fun window(widthDp: Int, heightDp: Int, posture: Posture = Posture()) =
        WindowAdaptiveInfo(WindowSizeClass(minWidthDp = widthDp, minHeightDp = heightDp), posture)

    @Test
    fun aTabletGetsTwoPanes() {
        assertEquals(2, paneDirectiveFor(window(840, 480)).maxHorizontalPartitions)
    }

    @Test
    fun aPhoneOnItsSideGetsOnePane() {
        // 914 × 411 dp: expanded width, compact height.
        assertEquals(1, paneDirectiveFor(window(840, 0)).maxHorizontalPartitions)
    }

    @Test
    fun mediumAndCompactWidthsGetOnePane() {
        assertEquals(1, paneDirectiveFor(window(600, 900)).maxHorizontalPartitions)
        assertEquals(1, paneDirectiveFor(window(0, 900)).maxHorizontalPartitions)
    }

    @Test
    fun aFlatHingeIsKeptBetweenThePanes() {
        // Material's own policy avoids only a separating hinge; ours avoids a flat one too.
        val hinge = HingeInfo(
            bounds = Rect(1_000f, 0f, 1_000f, 1_600f),
            isFlat = true,
            isVertical = true,
            isSeparating = false,
            isOccluding = false,
        )
        val directive = paneDirectiveFor(window(840, 480, Posture(isTabletop = false, hingeList = listOf(hinge))))
        assertEquals(2, directive.maxHorizontalPartitions)
        assertEquals(listOf(hinge.bounds), directive.excludedBounds)
    }

    @Test
    fun noHingeExcludesNothing() {
        assertTrue(paneDirectiveFor(window(840, 480)).excludedBounds.isEmpty())
    }
}
