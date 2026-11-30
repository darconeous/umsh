package com.voria.umsh.designsystem

import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.layout.Layout
import androidx.compose.ui.unit.Constraints
import androidx.compose.ui.unit.dp

/**
 * Two answers that fill the row: [secondary] then [primary], each in its
 * half, while both labels fit on one line there; otherwise stacked full
 * width with [primary] on top (`large-text.svg` AQ-8). Each button takes
 * the width it is given.
 */
@Composable
fun PairedButtons(secondary: @Composable () -> Unit, primary: @Composable () -> Unit, modifier: Modifier = Modifier) {
    Layout(contents = listOf(secondary, primary), modifier = modifier.fillMaxWidth()) { (secondaries, primaries), constraints ->
        val width = constraints.maxWidth
        val gap = PAIR_GAP.roundToPx()
        val stackGap = STACK_GAP.roundToPx()
        val half = ((width - gap) / 2).coerceAtLeast(0)
        val beside = constraints.hasBoundedWidth &&
            (secondaries + primaries).all { it.maxIntrinsicWidth(Constraints.Infinity) <= half }
        if (beside) {
            val fixed = Constraints.fixedWidth(half).copy(maxHeight = constraints.maxHeight)
            val second = secondaries.map { it.measure(fixed) }
            val first = primaries.map { it.measure(fixed) }
            val height = (second + first).maxOfOrNull { it.height } ?: 0
            layout(width, height) {
                second.forEach { it.placeRelative(0, (height - it.height) / 2) }
                first.forEach { it.placeRelative(width - it.width, (height - it.height) / 2) }
            }
        } else {
            val full = Constraints.fixedWidth(width).copy(maxHeight = constraints.maxHeight)
            val stack = primaries.map { it.measure(full) } + secondaries.map { it.measure(full) }
            val height = stack.sumOf { it.height } + stackGap * (stack.size - 1).coerceAtLeast(0)
            layout(width, height) {
                var y = 0
                stack.forEach {
                    it.placeRelative(0, y)
                    y += it.height + stackGap
                }
            }
        }
    }
}

private val PAIR_GAP = 12.dp
private val STACK_GAP = 8.dp
