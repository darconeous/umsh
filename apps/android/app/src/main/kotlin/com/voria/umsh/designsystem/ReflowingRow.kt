package com.voria.umsh.designsystem

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.widthIn
import androidx.compose.material3.ListItem
import androidx.compose.material3.ListItemColors
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.LocalTextStyle
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ProvideTextStyle
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.ReadOnlyComposable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.LayoutDirection

/**
 * Where a [ReflowingRow]'s trailing content goes when the row reflows
 * (`large-text.svg` AQ-1, AQ-2).
 */
enum class RowTrailing {
    /** A value, a time or a dropdown: under the text, at the start. Beside it, at most half the row. */
    Value,

    /** A switch or a button: under the text, at the end. */
    Control,

    /** A chevron, a check, a spinner or an icon button: beside the text at every size. */
    Beside,
}

/**
 * The text width under which rows reflow: a row's width in dp divided by
 * the font scale (`large-text.svg` AQ-1's note). One rule covers font
 * scale, Display size, split screen and a narrow list pane.
 */
const val REFLOW_TEXT_WIDTH = 250f

/** A row [width] wide reflows at [fontScale]. */
fun rowReflows(width: Dp, fontScale: Float): Boolean = width.value / fontScale < REFLOW_TEXT_WIDTH

/** Inside a [ReflowingRow] (or anything that follows its rule), whether it has reflowed. */
val LocalRowReflowed = staticCompositionLocalOf { false }

/** [lines] where the row keeps its drawn shape; every line the text needs once it has reflowed. */
@Composable
@ReadOnlyComposable
fun reflowLines(lines: Int): Int = if (LocalRowReflowed.current) Int.MAX_VALUE else lines

/**
 * Text aligned to the layout's start, whatever the script it is written
 * in: a name or a title in a row, a top bar or a page (open decision
 * "Names in right-to-left layouts"). Its characters keep their own
 * direction; only where the lines sit changes. Message bodies keep
 * following their content and do not use this.
 */
@Composable
@ReadOnlyComposable
fun layoutStartAlign(): TextAlign = if (LocalLayoutDirection.current == LayoutDirection.Rtl) TextAlign.Right else TextAlign.Left

/**
 * Material's [ListItem] with the large-text rule (`large-text.svg`): when
 * the row's width divided by the font scale is under [REFLOW_TEXT_WIDTH],
 * the [trailingContent] moves under the text, where [trailing] says, and
 * titles may take every line they need ([reflowLines]). Below that, a
 * [RowTrailing.Value] takes at most half the row and wraps there, so it
 * never squeezes the title. The title aligns to the layout's start.
 */
@Composable
fun ReflowingRow(
    headlineContent: @Composable () -> Unit,
    modifier: Modifier = Modifier,
    supportingContent: (@Composable () -> Unit)? = null,
    leadingContent: (@Composable () -> Unit)? = null,
    trailingContent: (@Composable () -> Unit)? = null,
    trailing: RowTrailing = RowTrailing.Value,
    colors: ListItemColors = ListItemDefaults.colors(),
) {
    // [modifier] belongs to the ListItem: its click, toggle and merged semantics
    // must sit on the node that carries the row's text, which ListItem merges.
    BoxWithConstraints {
        val reflowed = rowReflows(maxWidth, LocalDensity.current.fontScale)
        val under = trailingContent != null && reflowed && trailing != RowTrailing.Beside
        val half = maxWidth / 2
        CompositionLocalProvider(LocalRowReflowed provides reflowed) {
            ListItem(
                headlineContent = {
                    ProvideTextStyle(LocalTextStyle.current.copy(textAlign = layoutStartAlign()), headlineContent)
                },
                supportingContent = when {
                    under -> {
                        {
                            Column {
                                supportingContent?.invoke()
                                // The trailing slot's own style and color, as it had beside the text.
                                CompositionLocalProvider(LocalContentColor provides colors.trailingIconColor) {
                                    ProvideTextStyle(MaterialTheme.typography.labelSmall) {
                                        Box(
                                            Modifier.fillMaxWidth(),
                                            contentAlignment = if (trailing == RowTrailing.Control) Alignment.TopEnd else Alignment.TopStart,
                                        ) { trailingContent?.invoke() }
                                    }
                                }
                            }
                        }
                    }
                    else -> supportingContent
                },
                leadingContent = leadingContent,
                trailingContent = if (trailingContent == null || under) {
                    null
                } else if (trailing == RowTrailing.Value) {
                    { Box(Modifier.widthIn(max = half)) { trailingContent() } }
                } else {
                    trailingContent
                },
                colors = colors,
                modifier = modifier,
            )
        }
    }
}
