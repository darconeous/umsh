package com.voria.umsh.features.map

import android.content.Context
import android.graphics.Bitmap
import android.util.LruCache
import androidx.annotation.DrawableRes
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Canvas
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.Outline
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.graphics.addOutline
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.graphics.asAndroidPath
import androidx.compose.ui.graphics.drawOutline
import androidx.compose.ui.graphics.drawscope.CanvasDrawScope
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.drawIntoCanvas
import androidx.compose.ui.graphics.drawscope.translate
import androidx.compose.ui.graphics.nativeCanvas
import androidx.compose.ui.graphics.toArgb
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.TextMeasurer
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.drawText
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.LineHeightStyle
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Constraints
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import com.voria.umsh.R
import com.voria.umsh.designsystem.AvatarStyle
import com.voria.umsh.designsystem.PeerAvatarOutline
import com.voria.umsh.designsystem.PeerAvatarShape
import com.voria.umsh.designsystem.opaque
import com.voria.umsh.models.NodeHint

/** What one pin looks like: everything its bitmap depends on but the colors and the density. */
data class PinSpec(
    val hint: NodeHint,
    val shape: PeerAvatarShape,
    val favorite: Boolean,
    /** A repeater said so: a dashed ring and the broadcast badge. */
    val reported: Boolean,
    /** False: nobody vouched for the position, and the amber warning says so. */
    val attributable: Boolean,
    val selected: Boolean,
)

/** The theme's colors a pin is drawn in. */
data class PinColors(
    val surface: Color,
    val accent: Color,
    /** A reported pin's dashed ring, and the broadcast badge. */
    val muted: Color,
    val favoriteStar: Color,
    /** The unverified position's warning. */
    val caution: Color,
    val text: Color,
    val dark: Boolean,
)

/**
 * Draws the map's pins into bitmaps for MapLibre (`map.svg` 1–2; iOS
 * `MapNodeMarker`): the node's avatar by the same rules as
 * [com.voria.umsh.designsystem.PeerAvatar] (the canonical
 * [PeerAvatarOutline], [AvatarStyle]'s fill and lettering) on a backing
 * the surface's color, over a tail that points at the coordinate. A
 * favorite carries its star; a repeater's report a dashed ring and the
 * broadcast badge; an unverified position the amber warning; a selected
 * pin is larger, with an accent ring. The pin's tip is the bitmap's
 * bottom center.
 *
 * Off the main thread: one instance per density, used from one thread at
 * a time (its [TextMeasurer] is not shared).
 */
class PinBitmaps(
    private val context: Context,
    /** The screen's density; its font scale is ignored for avatars, as [com.voria.umsh.designsystem.PeerAvatar] ignores it. */
    private val screen: Density,
    private val textMeasurer: TextMeasurer,
    /** The screen's own density with its font scale, for This radio's label. */
    private val labelDensity: Density = screen,
) {
    private val cache = object : LruCache<Any, Bitmap>(CACHE_BYTES) {
        override fun sizeOf(key: Any, value: Bitmap) = value.byteCount
    }

    /** What MapLibre's style knows this pin's image by. */
    fun imageId(spec: PinSpec, colors: PinColors): String =
        PIN_PREFIX + spec.hint.octets.hex() +
            "-" + spec.shape.ordinal + (if (spec.favorite) "f" else "") + (if (spec.reported) "r" else "") +
            (if (spec.attributable) "" else "u") + (if (spec.selected) "s" else "") + (if (colors.dark) "d" else "l")

    /** The pin for [spec], drawn once per spec, appearance and density. */
    fun pin(spec: PinSpec, colors: PinColors): Bitmap {
        val key = Triple(spec, colors, screen.density)
        return cache.get(key) ?: draw(spec, colors).also { cache.put(key, it) }
    }

    /** Where the avatar sits in [spec]'s bitmap, in pixels: what a test compares with the Compose avatar. */
    fun avatarRect(spec: PinSpec): Rect = layout(spec).avatar

    /** This radio's marker: an accent dot in a ring, [label] under it in a pill; the dot's center is the bitmap's center. */
    fun radioMarker(label: String, colors: PinColors): Bitmap {
        val key = Triple(label, colors, labelDensity.density * 1000 + labelDensity.fontScale)
        return cache.get(key) ?: drawRadio(label, colors).also { cache.put(key, it) }
    }

    fun clear() = cache.evictAll()

    private class Layout(
        val width: Int,
        val height: Int,
        /** The surface-colored backing behind the avatar. */
        val backing: Rect,
        val avatar: Rect,
        val tailTop: Float,
    )

    private fun layout(spec: PinSpec): Layout = with(screen) {
        val diameter = (if (spec.selected) SELECTED_DP else AVATAR_DP).dp.toPx()
        val pad = BACKING_PAD_DP.dp.toPx()
        val margin = diameter * 0.2f + 3.dp.toPx()
        val backingSide = diameter + 2 * pad
        val width = kotlin.math.ceil(backingSide + 2 * margin).toInt()
        val overlap = 2.dp.toPx()
        val tail = TAIL_HEIGHT_DP.dp.toPx()
        val height = kotlin.math.ceil(margin + backingSide - overlap + tail).toInt()
        val left = (width - backingSide) / 2
        val backing = Rect(Offset(left, margin), Size(backingSide, backingSide))
        val avatar = Rect(Offset(left + pad, margin + pad), Size(diameter, diameter))
        Layout(width, height, backing, avatar, margin + backingSide - overlap)
    }

    private fun draw(spec: PinSpec, colors: PinColors): Bitmap {
        val layout = layout(spec)
        return render(layout.width, layout.height) {
            val backingShape: Shape = if (spec.shape == PeerAvatarShape.Triangle) CircleShape else PeerAvatarOutline(spec.shape)
            val backingOutline = backingShape.createOutline(layout.backing.size, LayoutDirection.Ltr, screen)
            // The tail, then the backing over its top, both with a soft shadow.
            val tailHalf = TAIL_WIDTH_DP.dp.toPx() / 2
            val tail = Path().apply {
                moveTo(size.width / 2 - tailHalf, layout.tailTop)
                lineTo(size.width / 2 + tailHalf, layout.tailTop)
                lineTo(size.width / 2, size.height)
                close()
            }
            val backingPath = Path().apply {
                addOutline(backingOutline)
                translate(layout.backing.topLeft)
            }
            shadowed(Path().apply { op(backingPath, tail, androidx.compose.ui.graphics.PathOperation.Union) }, colors.surface)

            drawAvatar(spec, layout.avatar)

            // The ring: dashed for a report, solid accent when selected.
            val ringWidth = (if (spec.selected) 2.5f else 1.5f).dp.toPx()
            if (spec.reported || spec.selected) {
                val inset = Size(layout.backing.width - ringWidth, layout.backing.height - ringWidth)
                val ring = backingShape.createOutline(inset, LayoutDirection.Ltr, screen)
                translate(layout.backing.left + ringWidth / 2, layout.backing.top + ringWidth / 2) {
                    drawOutline(
                        ring,
                        if (spec.selected) colors.accent else colors.muted,
                        style = Stroke(
                            width = ringWidth,
                            pathEffect = if (spec.reported) PathEffect.dashPathEffect(floatArrayOf(4.dp.toPx(), 3.dp.toPx())) else null,
                        ),
                    )
                }
            }

            val diameter = layout.avatar.width
            if (spec.favorite) {
                // Where PeerAvatar puts it: over the top-end corner.
                val radius = diameter * 0.18f
                val center = Offset(layout.avatar.right - diameter * 0.04f, layout.avatar.top + diameter * 0.04f)
                drawCircle(colors.surface, radius, center)
                drawIcon(R.drawable.ic_star, colors.favoriteStar, center, diameter * 0.28f)
            }
            if (!spec.attributable || spec.reported) {
                val radius = diameter * 0.2f
                val center = Offset(layout.backing.right - radius * 0.6f, layout.backing.bottom - radius * 0.6f)
                drawCircle(colors.surface, radius, center)
                if (spec.attributable) {
                    drawIcon(R.drawable.ic_cell_tower, colors.muted, center, radius * 1.4f)
                } else {
                    drawIcon(R.drawable.ic_warning, colors.caution, center, radius * 1.5f)
                }
            }
        }
    }

    /** The avatar as [com.voria.umsh.designsystem.PeerAvatar] draws it, into [rect]. */
    private fun DrawScope.drawAvatar(spec: PinSpec, rect: Rect) {
        val style = AvatarStyle.peer(spec.hint.octets.toByteArray(), spec.hint.text)
        val outline = PeerAvatarOutline(spec.shape).createOutline(rect.size, LayoutDirection.Ltr, screen)
        translate(rect.left, rect.top) { drawOutline(outline, opaque(style.fill)) }
        val sizeDp = rect.width / screen.density
        val fontRatio = style.fontRatio * spec.shape.fontScale
        val lineSpacingRatio = style.lineSpacingRatio * spec.shape.fontScale
        // As StackedLettering: dp straight to sp, the font scale divided out.
        val text = textMeasurer.measure(
            AnnotatedString(style.lines.filter { it.isNotEmpty() }.joinToString("\n")),
            style = TextStyle(
                color = if (style.whiteText) Color.White else Color.Black,
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.SemiBold,
                fontSize = (sizeDp * fontRatio).sp,
                lineHeight = (sizeDp * fontRatio * 1.2f + sizeDp * lineSpacingRatio).sp,
                lineHeightStyle = LineHeightStyle(LineHeightStyle.Alignment.Center, LineHeightStyle.Trim.Both),
                textAlign = TextAlign.Center,
            ),
            softWrap = false,
            maxLines = 2,
            density = Density(screen.density, fontScale = 1f),
        )
        val offsetY = rect.height * spec.shape.textCenterOffsetRatio
        drawText(
            text,
            topLeft = Offset(
                rect.center.x - text.size.width / 2f,
                rect.center.y - text.size.height / 2f + offsetY,
            ),
        )
    }

    private fun drawRadio(label: String, colors: PinColors): Bitmap = with(screen) {
        val dot = RADIO_DOT_DP.dp.toPx()
        val ring = 3.dp.toPx()
        val gap = 4.dp.toPx()
        val text = textMeasurer.measure(
            AnnotatedString(label),
            style = TextStyle(color = colors.text, fontSize = 12.sp, fontWeight = FontWeight.Medium),
            softWrap = false,
            maxLines = 1,
            constraints = Constraints(),
            density = labelDensity,
        )
        val pillPadX = 8.dp.toPx()
        val pillPadY = 2.dp.toPx()
        val pill = Size(text.size.width + 2 * pillPadX, text.size.height + 2 * pillPadY)
        val shadowRoom = 4.dp.toPx()
        val halfBelow = dot / 2 + ring + gap + pill.height + shadowRoom
        val width = kotlin.math.ceil(maxOf(pill.width, dot + 2 * ring) + 2 * shadowRoom).toInt()
        val height = kotlin.math.ceil(2 * halfBelow).toInt()
        render(width, height) {
            val center = Offset(size.width / 2, size.height / 2)
            shadowed(Path().apply { addOval(Rect(center, dot / 2 + ring)) }, colors.surface)
            drawCircle(colors.accent, dot / 2, center)
            val pillTop = center.y + dot / 2 + ring + gap
            val pillRect = Rect(Offset(center.x - pill.width / 2, pillTop), pill)
            shadowed(
                Path().apply { addRoundRect(androidx.compose.ui.geometry.RoundRect(pillRect, androidx.compose.ui.geometry.CornerRadius(pill.height / 2))) },
                colors.surface,
            )
            drawText(text, topLeft = Offset(pillRect.left + pillPadX, pillRect.top + pillPadY))
        }
    }

    private fun DrawScope.shadowed(path: Path, color: Color) {
        val paint = android.graphics.Paint(android.graphics.Paint.ANTI_ALIAS_FLAG).apply {
            this.color = color.toArgb()
            setShadowLayer(3.dp.toPx(), 0f, 1.dp.toPx(), SHADOW)
        }
        drawIntoCanvas { it.nativeCanvas.drawPath(path.asAndroidPath(), paint) }
    }

    private fun DrawScope.drawIcon(@DrawableRes id: Int, tint: Color, center: Offset, side: Float) {
        val drawable = ContextCompat.getDrawable(context, id)?.mutate() ?: return
        drawable.setTint(tint.toArgb())
        val half = side / 2
        drawable.setBounds((center.x - half).toInt(), (center.y - half).toInt(), (center.x + half).toInt(), (center.y + half).toInt())
        drawIntoCanvas { drawable.draw(it.nativeCanvas) }
    }

    private fun render(width: Int, height: Int, block: DrawScope.() -> Unit): Bitmap {
        val image = ImageBitmap(width, height)
        CanvasDrawScope().draw(screen, LayoutDirection.Ltr, Canvas(image), Size(width.toFloat(), height.toFloat()), block)
        return image.asAndroidBitmap()
    }

    private companion object {
        const val AVATAR_DP = 34f
        const val SELECTED_DP = 44f
        const val BACKING_PAD_DP = 3f
        const val TAIL_WIDTH_DP = 10f
        const val TAIL_HEIGHT_DP = 6f
        const val RADIO_DOT_DP = 16f
        const val SHADOW = 0x40000000
        const val CACHE_BYTES = 4 * 1024 * 1024
    }
}

/** What every pin image's id starts with; This radio's marker has its own. */
internal const val PIN_PREFIX = "pin-"
