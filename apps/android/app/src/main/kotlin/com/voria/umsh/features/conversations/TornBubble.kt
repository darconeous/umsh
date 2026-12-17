package com.voria.umsh.features.conversations

import androidx.compose.foundation.background
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawWithCache
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Outline
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.voria.umsh.R
import com.voria.umsh.app.Tags
import com.voria.umsh.models.MessagePiece
import com.voria.umsh.models.PartGap
import kotlin.math.max
import kotlin.math.roundToInt

/** What can be done at a tear: ask for the missing parts, and the message's own menu. */
internal class TearActions(val onAsk: () -> Unit, val onMenu: () -> Unit)

/**
 * A message that came in part: its bubble torn where a part is missing,
 * with a label at each tear. The pieces are one width, so the teeth on
 * either side of a tear match. [content] draws a piece's text, and is told
 * which is the first.
 */
@Composable
internal fun TornBubble(
    pieces: List<MessagePiece>,
    fill: Color,
    shape: RoundedCornerShape,
    modifier: Modifier,
    actions: TearActions?,
    content: @Composable (text: String, first: Boolean) -> Unit,
) {
    val first = pieces.indexOfFirst { it is MessagePiece.Text }
    Column(modifier.width(IntrinsicSize.Max), verticalArrangement = Arrangement.spacedBy(TEAR_SPACING)) {
        pieces.forEachIndexed { index, piece ->
            when (piece) {
                is MessagePiece.Gap -> TearLabel(piece.gap, actions)
                is MessagePiece.Text -> {
                    val tornTop = index > 0
                    val tornBottom = index < pieces.lastIndex
                    Column(
                        Modifier
                            .fillMaxWidth()
                            .background(fill, TornShape(shape, tornTop, tornBottom))
                            .padding(top = if (tornTop) TOOTH_DEPTH else 0.dp, bottom = if (tornBottom) TOOTH_DEPTH else 0.dp),
                    ) {
                        content(piece.text, index == first)
                    }
                }
            }
        }
    }
}

/**
 * What stands at a tear: a spinner while the part is awaited, else that it
 * is missing, as a button where it may be asked for. TalkBack reads it in
 * its place in the message, and the button apart from it.
 */
@Composable
internal fun TearLabel(gap: PartGap, actions: TearActions?) {
    val missing = stringResource(R.string.part_missing)
    val spoken = if (gap == PartGap.Coming) stringResource(R.string.part_coming) else missing
    // Sized with the text, so the row keeps its height as the gap's state changes.
    val (rowHeight, spinnerSize) = with(LocalDensity.current) { 18.sp.toDp() to 16.sp.toDp() }
    Box(
        Modifier
            .fillMaxWidth()
            .heightIn(min = rowHeight)
            .semantics { contentDescription = spoken }
            .testTag(Tags.TEAR),
        contentAlignment = Alignment.Center,
    ) {
        when {
            gap == PartGap.Coming -> {
                // Unseen: the room the label takes, so the bubble keeps its width when the part is asked for.
                AskLabel(Modifier.alpha(0f).clearAndSetSemantics {})
                CircularProgressIndicator(Modifier.size(spinnerSize).clearAndSetSemantics {}, strokeWidth = 2.4.dp)
            }
            gap == PartGap.Missing && actions != null -> AskLabel(
                Modifier
                    .clip(CircleShape)
                    .combinedClickable(
                        role = Role.Button,
                        onClickLabel = stringResource(R.string.menu_request_parts),
                        onLongClickLabel = stringResource(R.string.message_actions),
                        onLongClick = actions.onMenu,
                        onClick = actions.onAsk,
                    )
                    .heightIn(min = rowHeight),
            )
            else -> Text(
                missing,
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Center,
                modifier = Modifier.clearAndSetSemantics {},
            )
        }
    }
}

/** What a missing part that may be asked for says: an arrow, then the words. */
@Composable
private fun AskLabel(modifier: Modifier) {
    val color = MaterialTheme.colorScheme.primary
    Row(
        modifier.padding(horizontal = 8.dp),
        horizontalArrangement = Arrangement.spacedBy(3.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(
            painterResource(R.drawable.ic_arrow_downward),
            contentDescription = null,
            tint = color,
            modifier = Modifier.size(with(LocalDensity.current) { 12.sp.toDp() }),
        )
        Text(stringResource(R.string.part_missing), style = MaterialTheme.typography.labelMedium, color = color)
    }
}

/** A tear in status text, which has no bubble to show one. */
@Composable
internal fun TearLine(modifier: Modifier = Modifier) {
    val color = MaterialTheme.colorScheme.outline
    Spacer(
        modifier
            .fillMaxWidth()
            .height(TOOTH_DEPTH)
            .drawWithCache {
                val stroke = 1.5.dp.toPx()
                val path = Path()
                teeth(size.width - stroke, TOOTH_WIDTH.toPx(), size.height - stroke).forEachIndexed { index, (x, y) ->
                    if (index == 0) path.moveTo(x + stroke / 2, y + stroke / 2) else path.lineTo(x + stroke / 2, y + stroke / 2)
                }
                onDrawBehind { drawPath(path, color, style = Stroke(stroke, join = StrokeJoin.Round)) }
            },
    )
}

/** A piece of [whole] with teeth along its torn edges, whose corners are square. */
internal data class TornShape(val whole: RoundedCornerShape, val tornTop: Boolean, val tornBottom: Boolean) : Shape {
    override fun createOutline(size: Size, layoutDirection: LayoutDirection, density: Density): Outline {
        val depth = with(density) { TOOTH_DEPTH.toPx() }
        val teeth = teeth(size.width, with(density) { TOOTH_WIDTH.toPx() }, depth)
        val rtl = layoutDirection == LayoutDirection.Rtl
        val (topLeft, topRight) = with(whole) { if (rtl) topEnd to topStart else topStart to topEnd }
        val (bottomLeft, bottomRight) = with(whole) { if (rtl) bottomEnd to bottomStart else bottomStart to bottomEnd }
        val path = Path()

        /** The corner whose box's top left is [x], [y], turned clockwise from [start] degrees. */
        fun corner(x: Float, y: Float, radius: Float, start: Float) =
            path.arcTo(Rect(Offset(x, y), Size(2 * radius, 2 * radius)), start, 90f, forceMoveTo = false)

        if (tornTop) {
            path.moveTo(0f, 0f)
            teeth.forEach { path.lineTo(it.x, it.y) }
        } else {
            val left = topLeft.toPx(size, density)
            val right = topRight.toPx(size, density)
            path.moveTo(0f, left)
            corner(0f, 0f, left, 180f)
            corner(size.width - 2 * right, 0f, right, 270f)
        }
        if (tornBottom) {
            teeth.asReversed().forEach { path.lineTo(it.x, size.height - depth + it.y) }
        } else {
            val right = bottomRight.toPx(size, density)
            val left = bottomLeft.toPx(size, density)
            corner(size.width - 2 * right, size.height - 2 * right, right, 0f)
            corner(0f, size.height - 2 * left, left, 90f)
        }
        path.close()
        return Outline.Generic(path)
    }
}

/**
 * A torn edge [width] long, from left to right: a whole number of teeth,
 * about [toothWidth] each, pointing down by [depth]. Both edges of a tear
 * are this one line.
 */
internal fun teeth(width: Float, toothWidth: Float, depth: Float): List<Offset> {
    val count = max(2, (width / toothWidth).roundToInt())
    return List(2 * count + 1) { Offset(width * it / (2 * count), if (it % 2 == 0) 0f else depth) }
}

private val TOOTH_WIDTH = 16.dp
private val TOOTH_DEPTH = 7.dp

/** Between a torn edge and its label. */
internal val TEAR_SPACING = 2.dp
