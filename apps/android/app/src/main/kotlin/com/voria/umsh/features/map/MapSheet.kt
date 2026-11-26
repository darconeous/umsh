package com.voria.umsh.features.map

import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.AnimationVector1D
import androidx.compose.animation.core.spring
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.Orientation
import androidx.compose.foundation.gestures.draggable
import androidx.compose.foundation.gestures.rememberDraggableState
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.layout.layout
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.CustomAccessibilityAction
import androidx.compose.ui.semantics.customActions
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.constrainHeight
import androidx.compose.ui.unit.dp
import com.voria.umsh.R
import com.voria.umsh.app.Tags
import kotlin.math.roundToInt
import kotlinx.coroutines.launch

/**
 * How tall the sheet rests at [detent], out of [available]: never the whole
 * height, so the map stays visible enough to say where the list is, and
 * never past [ceiling] (the chips stay reachable on a short screen).
 * Also what the camera aims around.
 */
fun sheetHeight(detent: SheetDetent, available: Dp, peek: Dp, ceiling: Dp = available): Dp = when (detent) {
    SheetDetent.Peek -> peek
    SheetDetent.Half -> maxOf(peek, minOf(available * 0.45f, ceiling))
    SheetDetent.Tall -> maxOf(peek, minOf(available * 0.88f, ceiling))
}

/**
 * The map's list as a sheet with three detents (`map.svg` 1–2; iOS
 * `MapBottomCard`): peek, half and tall. Material 3's scaffold sheet has
 * two, so it is drawn here. It sits in the tab's own layout, above the
 * navigation bar, never covering it. Only the grabber and the header drag
 * it, and a drag settles to the detent the finger was headed for; the
 * list scrolls at every height. TalkBack expands and collapses it from
 * the header.
 */
@Composable
fun MapSheet(
    detent: SheetDetent,
    onDetent: (SheetDetent) -> Unit,
    available: Dp,
    peek: Dp,
    /** The tallest the sheet rests: below the chips. */
    ceiling: Dp,
    /**
     * The sheet's live height in pixels, held by the caller so what floats
     * above it (the scale and the attribution) reads it while laying out,
     * never while composing: a drag or a settle moves them in the same frame.
     */
    height: Animatable<Float, AnimationVector1D>,
    /** The grabber and header's height, in pixels: what the peek is built from. */
    onHeaderHeight: (Int) -> Unit,
    header: @Composable () -> Unit,
    modifier: Modifier = Modifier,
    content: @Composable () -> Unit,
) {
    val density = LocalDensity.current
    val scope = rememberCoroutineScope()
    val resting = sheetHeight(detent, available, peek, ceiling)
    val restingPx = with(density) { resting.toPx() }
    var dragging by remember { mutableStateOf(false) }
    val currentDetent by rememberUpdatedState(detent)
    val currentAvailable by rememberUpdatedState(available)
    val currentPeek by rememberUpdatedState(peek)
    val currentCeiling by rememberUpdatedState(ceiling)

    LaunchedEffect(restingPx, dragging) {
        if (!dragging) height.animateTo(restingPx, spring(dampingRatio = 0.85f, stiffness = 400f))
    }

    fun restingPx(of: SheetDetent): Float = with(density) { sheetHeight(of, currentAvailable, currentPeek, currentCeiling).toPx() }

    // The finger's height, kept here rather than read back from [height]: a snap
    // lands a frame later, and deltas read against it in between would be lost.
    var dragHeight by remember { mutableFloatStateOf(0f) }
    val dragState = rememberDraggableState { delta ->
        val tall = restingPx(SheetDetent.Tall)
        val low = restingPx(SheetDetent.Peek)
        // Past either end the sheet still follows, reluctantly.
        val raw = dragHeight - delta
        dragHeight = if (raw > tall || raw < low) dragHeight - delta / 4 else raw
        val next = dragHeight
        scope.launch { height.snapTo(next) }
    }
    val expand = stringResource(R.string.map_sheet_expand)
    val collapse = stringResource(R.string.map_sheet_collapse)
    val colors = MaterialTheme.colorScheme
    val shape = RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp)

    Column(
        modifier
            .fillMaxWidth()
            // Read while measuring: the sheet's motion relayouts it, and recomposes nothing.
            .layout { measurable, constraints ->
                val px = constraints.constrainHeight(height.value.roundToInt().coerceAtLeast(0))
                val placeable = measurable.measure(constraints.copy(minHeight = px, maxHeight = px))
                layout(placeable.width, placeable.height) { placeable.place(0, 0) }
            }
            .shadow(8.dp, shape)
            .clip(shape)
            .background(colors.surfaceContainerLow)
            .testTag(Tags.MAP_SHEET),
    ) {
        Column(
            Modifier
                .fillMaxWidth()
                .draggable(
                    dragState,
                    Orientation.Vertical,
                    onDragStarted = {
                        dragHeight = height.value
                        dragging = true
                    },
                    onDragStopped = { velocity ->
                        // Where the finger was headed, not where it stopped: a flick reaches the next detent.
                        val projected = dragHeight - velocity * FLING_SECONDS
                        val target = SheetDetent.entries.minBy { kotlin.math.abs(restingPx(it) - projected) }
                        onDetent(target)
                        dragging = false
                    },
                )
                // One item for TalkBack, the count with Expand and Collapse: an unmerged
                // column is not focusable, and its actions would be out of reach.
                .heightIn(min = 48.dp)
                .semantics(mergeDescendants = true) {
                    customActions = listOf(
                        CustomAccessibilityAction(expand) {
                            SheetDetent.entries.getOrNull(currentDetent.ordinal + 1)?.let(onDetent) != null
                        },
                        CustomAccessibilityAction(collapse) {
                            SheetDetent.entries.getOrNull(currentDetent.ordinal - 1)?.let(onDetent) != null
                        },
                    )
                }
                .onSizeChanged { onHeaderHeight(it.height) }
                .testTag(Tags.MAP_SHEET_HEADER),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            // The grabber; with the header below it, the 48 dp drag target.
            Box(Modifier.fillMaxWidth().heightIn(min = 24.dp).testTag(Tags.MAP_GRABBER), contentAlignment = Alignment.Center) {
                Box(
                    Modifier
                        .size(width = 32.dp, height = 4.dp)
                        .background(colors.onSurfaceVariant.copy(alpha = 0.4f), RoundedCornerShape(2.dp)),
                )
            }
            Box(Modifier.padding(bottom = 8.dp)) { header() }
        }
        Box(Modifier.weight(1f).fillMaxWidth()) { content() }
    }
}

/** How far ahead a fling's speed is projected, in seconds. */
private const val FLING_SECONDS = 0.2f
