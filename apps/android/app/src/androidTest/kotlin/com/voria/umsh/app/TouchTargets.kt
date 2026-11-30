package com.voria.umsh.app

import androidx.compose.ui.test.SemanticsNodeInteraction
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import org.junit.Assert.assertTrue

/**
 * The node takes touches across at least [minimum] in each direction: its
 * touch bounds, which `minimumInteractiveComponentSize` widens beyond what is
 * drawn, as TalkBack and a finger meet them. 48 dp is Android's guideline.
 */
fun SemanticsNodeInteraction.assertTouchTargetAtLeast(minimum: Dp): SemanticsNodeInteraction {
    val node = fetchSemanticsNode()
    val bounds = node.touchBoundsInRoot
    val density = node.layoutInfo.density
    val width = with(density) { bounds.width.toDp() }
    val height = with(density) { bounds.height.toDp() }
    assertTrue("touch target ${width.value} × ${height.value} dp is under ${minimum.value} dp", width >= minimum - EPSILON && height >= minimum - EPSILON)
    return this
}

fun SemanticsNodeInteraction.assertTouchTargetAtLeast48(): SemanticsNodeInteraction = assertTouchTargetAtLeast(48.dp)

/** Rounding: a 48 dp target at a fractional density measures a hair under. */
private val EPSILON = 0.5.dp
