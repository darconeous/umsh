package com.voria.umsh.designsystem

import androidx.annotation.DrawableRes
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.layout.Layout
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Constraints
import androidx.compose.ui.unit.dp

/**
 * One way on a page's tile row: an icon over a short label, the way a
 * contact card offers its verbs (Add peer's Other ways). The label wraps
 * to a second line rather than shrinking.
 */
@Composable
fun ActionTile(
    @DrawableRes icon: Int,
    label: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
) {
    Surface(
        onClick = onClick,
        enabled = enabled,
        shape = RoundedCornerShape(12.dp),
        color = MaterialTheme.colorScheme.surfaceContainer,
        modifier = modifier.semantics { role = Role.Button },
    ) {
        Column(
            Modifier
                .heightIn(min = 64.dp)
                .alpha(if (enabled) 1f else DISABLED_ALPHA)
                .padding(horizontal = 4.dp, vertical = 8.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(4.dp, Alignment.CenterVertically),
        ) {
            Icon(painterResource(icon), contentDescription = null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(24.dp))
            Text(
                label,
                style = MaterialTheme.typography.labelLarge,
                textAlign = TextAlign.Center,
                maxLines = 2,
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }
}

/**
 * [ActionTile]s side by side at equal widths and one height, or stacked
 * full width where the row's text would crowd ([rowReflows], the large
 * text rule).
 */
@Composable
fun ActionTileRow(modifier: Modifier = Modifier, content: @Composable () -> Unit) {
    Layout(content = content, modifier = modifier.fillMaxWidth()) { measurables, constraints ->
        val width = constraints.maxWidth
        val gap = TILE_GAP.roundToPx()
        if (measurables.isEmpty()) return@Layout layout(width, 0) {}
        val stacked = !constraints.hasBoundedWidth || rowReflows(width.toDp(), fontScale)
        if (stacked) {
            val full = Constraints(minWidth = width, maxWidth = width)
            val placeables = measurables.map { it.measure(full) }
            val height = placeables.sumOf { it.height } + gap * (placeables.size - 1)
            layout(width, height) {
                var y = 0
                placeables.forEach {
                    it.placeRelative(0, y)
                    y += it.height + gap
                }
            }
        } else {
            val count = measurables.size
            val tile = ((width - gap * (count - 1)) / count).coerceAtLeast(0)
            val height = measurables.maxOf { it.maxIntrinsicHeight(tile) }
            val placeables = measurables.map { it.measure(Constraints.fixed(tile, height)) }
            layout(width, height) {
                placeables.forEachIndexed { index, placeable -> placeable.placeRelative(index * (tile + gap), 0) }
            }
        }
    }
}

private val TILE_GAP = 8.dp
private const val DISABLED_ALPHA = 0.38f
