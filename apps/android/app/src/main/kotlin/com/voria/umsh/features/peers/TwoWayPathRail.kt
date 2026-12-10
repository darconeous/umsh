package com.voria.umsh.features.peers

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import com.voria.umsh.R
import com.voria.umsh.app.Tags
import com.voria.umsh.designsystem.HintLookupButton
import com.voria.umsh.designsystem.SignalBars
import com.voria.umsh.designsystem.SignalPresentation
import com.voria.umsh.designsystem.UmshColors
import com.voria.umsh.designsystem.isolated
import com.voria.umsh.designsystem.userIsolated
import com.voria.umsh.models.DisplayNames
import com.voria.umsh.models.Octets
import com.voria.umsh.models.PeerSummary
import com.voria.umsh.models.PingDirection
import com.voria.umsh.models.PingHop
import com.voria.umsh.models.PingReading
import com.voria.umsh.models.PingStop
import kotlinx.coroutines.Deferred

/**
 * Both ways a ping crossed (`two-way-ping.svg`, iOS `TwoWayPathRail`):
 * the way out down a rail at the start edge, the way back up one at the
 * end edge, and one row per stop between them. A stop is a dot on each
 * rail its way passed, tied to its name: in the middle when both ways
 * passed it, beside the one rail when only one did. Each hop is a
 * triangle on its rail, pointing the way it was sent and numbered from its
 * sender, in the gap just before the stop that heard it, with that reading
 * beside it. The rails follow the layout direction; the triangles point
 * along the path, not the reading direction, so they never mirror.
 *
 * A named repeater opens its page through [onOpen]; an unmatched hint
 * offers [lookUp] (the hint and the repeaters ahead of it) when the core
 * knows the way to it. Each stop and each hop is one TalkBack node.
 */
@Composable
fun TwoWayPathRail(
    layout: TwoWayLayout,
    peer: PeerSummary,
    names: DisplayNames,
    modifier: Modifier = Modifier,
    onOpen: ((PeerSummary) -> Unit)? = null,
    lookUp: ((Octets, List<Octets>) -> Deferred<Unit>)? = null,
) {
    val colors = RailColors(
        out = if (layout.pending || !layout.route.outReported) MaterialTheme.colorScheme.outline else MaterialTheme.colorScheme.primary,
        back = if (layout.pending) MaterialTheme.colorScheme.outline else UmshColors.fixed.pingBack,
        tie = MaterialTheme.colorScheme.outlineVariant,
    )
    Column(modifier.fillMaxWidth()) {
        RailHeader()
        layout.rows.indices.forEach { index ->
            if (index > 0) GapRow(layout, index, peer, names, colors)
            StopRow(layout, index, peer, names, colors, onOpen, lookUp)
        }
    }
}

/** The rails' colors: a way not known yet, or not reported, is drawn in the outline's gray. */
private data class RailColors(val out: Color, val back: Color, val tie: Color) {
    fun of(direction: PingDirection) = if (direction == PingDirection.Out) out else back
}

/** The width each rail stands in, at the start and end edges. */
private val RAIL = 32.dp
private val DOT = 4.dp
private val STROKE = 2.dp

/** The least length of a tie between a rail and a stop's name. */
private val MIN_TIE = 16.dp

/** A one-way row's name stands this far past [MIN_TIE] from its rail. */
private val ONE_WAY_TIE = 4.dp

/** "▼ Out" over the start rail, "Back ▲" over the end one. */
@Composable
private fun RailHeader() {
    val out = MaterialTheme.colorScheme.primary
    val back = UmshColors.fixed.pingBack
    Row(Modifier.fillMaxWidth().padding(bottom = 8.dp), verticalAlignment = Alignment.CenterVertically) {
        Box(Modifier.width(RAIL), contentAlignment = Alignment.Center) { HopTriangle(PingDirection.Out, out, 14.dp) }
        // Each label wraps within its own half, so a long one never squeezes the other out.
        Text(stringResource(R.string.ping_out), style = MaterialTheme.typography.labelLarge, color = out, modifier = Modifier.weight(1f))
        Text(
            stringResource(R.string.ping_back),
            style = MaterialTheme.typography.labelLarge,
            color = back,
            textAlign = TextAlign.End,
            modifier = Modifier.weight(1f),
        )
        Box(Modifier.width(RAIL), contentAlignment = Alignment.Center) { HopTriangle(PingDirection.Back, back, 14.dp) }
    }
}

/**
 * One stop: a dot on each rail its way passed, tied to the name by a faint
 * line. The name sits in the middle, or beside the rail of the one way that
 * passed a repeater. The rails pass through above and below it in the
 * style of the gaps on either side.
 */
@Composable
private fun StopRow(
    layout: TwoWayLayout,
    index: Int,
    peer: PeerSummary,
    names: DisplayNames,
    colors: RailColors,
    onOpen: ((PeerSummary) -> Unit)?,
    lookUp: ((Octets, List<Octets>) -> Deferred<Unit>)?,
) {
    val row = layout.rows[index]
    val last = layout.rows.lastIndex
    val named = layout.name(index)
    val open = named?.let { node -> onOpen?.let { { it(node) } } }
    val openLabel = stringResource(R.string.open_peer_page)
    val ties = !layout.pending
    val side = if (layout.pending) null else row.oneWay
    Box(
        Modifier
            .fillMaxWidth()
            .heightIn(min = if (open != null) 48.dp else 32.dp)
            .then(if (open != null) Modifier.clickable(onClickLabel = openLabel, onClick = open) else Modifier)
            .semantics(mergeDescendants = true) {}
            .stopTag(row.stop)
            .drawBehind {
                for (direction in PingDirection.entries) {
                    val x = railX(direction)
                    val color = colors.of(direction)
                    val above = if (index > 0) layout.railStyle(direction, index) else null
                    val below = if (index < last) layout.railStyle(direction, index + 1) else null
                    // One line where the style runs on through, so no seam shows at the row's middle.
                    if (above != null && above == below) {
                        railLine(x, 0f, size.height, color, above)
                    } else {
                        above?.let { railLine(x, 0f, size.height / 2, color, it) }
                        below?.let { railLine(x, size.height / 2, size.height, color, it) }
                    }
                    val tied = if (direction == PingDirection.Out) row.out else row.back
                    if (tied) drawCircle(color, DOT.toPx(), Offset(x, size.height / 2))
                }
            },
        contentAlignment = Alignment.Center,
    ) {
        // The name stays out of the ties' least length, so a long or wrapped name still has its ties.
        Row(
            Modifier.fillMaxWidth().padding(horizontal = RAIL + MIN_TIE),
            horizontalArrangement = if (side == PingDirection.Back) Arrangement.End else Arrangement.Start,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            when (side) {
                PingDirection.Out -> {
                    Tie(true, colors.tie, PingDirection.Out, Modifier.width(ONE_WAY_TIE))
                    StopName(layout, index, peer, names, open != null, lookUp, side, Modifier.weight(1f, fill = false))
                }
                PingDirection.Back -> {
                    StopName(layout, index, peer, names, open != null, lookUp, side, Modifier.weight(1f, fill = false))
                    Tie(true, colors.tie, PingDirection.Back, Modifier.width(ONE_WAY_TIE))
                }
                null -> {
                    Tie(ties && row.out, colors.tie, PingDirection.Out, Modifier.weight(1f))
                    StopName(layout, index, peer, names, open != null, lookUp)
                    Tie(ties && row.back, colors.tie, PingDirection.Back, Modifier.weight(1f))
                }
            }
        }
    }
}

/**
 * The faint line from a rail's dot to the name, stopping short of it. It
 * reaches past its own box across the row's [MIN_TIE] padding to the rail.
 */
@Composable
private fun Tie(shown: Boolean, color: Color, direction: PingDirection, modifier: Modifier) {
    Box(
        modifier.height(1.dp).drawBehind {
            if (!shown) return@drawBehind
            val gap = 8.dp.toPx()
            val reach = RAIL.toPx() / 2 + MIN_TIE.toPx()
            // The out rail lies on this spacer's start side, the back rail on its end side.
            val railOnLeft = (direction == PingDirection.Out) == (layoutDirection == LayoutDirection.Ltr)
            val (from, to) = if (railOnLeft) -reach to size.width - gap else gap to size.width + reach
            drawLine(color, Offset(from, size.height / 2), Offset(to, size.height / 2), strokeWidth = 1.dp.toPx())
        },
    )
}

@Composable
private fun StopName(
    layout: TwoWayLayout,
    index: Int,
    peer: PeerSummary,
    names: DisplayNames,
    opens: Boolean,
    lookUp: ((Octets, List<Octets>) -> Deferred<Unit>)?,
    beside: PingDirection? = null,
    modifier: Modifier = Modifier,
) {
    val row = layout.rows[index]
    val named = layout.name(index)
    Row(modifier.padding(vertical = 4.dp), verticalAlignment = Alignment.CenterVertically) {
        // Weighted, so the chevron or the lookup button is measured first and keeps its size when the name wraps.
        Column(
            Modifier.weight(1f, fill = false),
            horizontalAlignment = when (beside) {
                null -> Alignment.CenterHorizontally
                PingDirection.Out -> Alignment.Start
                PingDirection.Back -> Alignment.End
            },
        ) {
            when (val stop = row.stop) {
                PingStop.ThisPhone -> EndName(stringResource(R.string.path_this_phone))
                PingStop.Peer -> EndName(peerTitle(peer, names))
                is PingStop.Repeater -> if (named != null && beside != null) {
                    // Beside a rail the hint rides on the name's line. Left and Right, not
                    // Start and End: those follow the name's own script, not the layout.
                    val railOnLeft = (beside == PingDirection.Out) == (LocalLayoutDirection.current == LayoutDirection.Ltr)
                    Row {
                        Text(
                            names.peer(named),
                            style = MaterialTheme.typography.bodyLarge,
                            textAlign = if (railOnLeft) TextAlign.Left else TextAlign.Right,
                            modifier = Modifier.weight(1f, fill = false).alignByBaseline(),
                        )
                        Text(
                            isolated(stop.hint.text),
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(start = 6.dp).alignByBaseline(),
                        )
                    }
                } else if (named != null) {
                    Text(names.peer(named), style = MaterialTheme.typography.bodyLarge, textAlign = TextAlign.Center)
                    Text(
                        isolated(stop.hint.text),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                } else {
                    val spoken = stringResource(R.string.repeater_hint_row, isolated(stop.hint.text))
                    Text(
                        isolated(stop.hint.text),
                        style = MaterialTheme.typography.bodyLarge,
                        modifier = Modifier.clearAndSetSemantics { contentDescription = spoken },
                    )
                }
            }
        }
        val stop = row.stop
        if (opens) {
            Icon(
                painterResource(R.drawable.ic_chevron_right),
                contentDescription = null,
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.size(20.dp),
            )
        } else if (stop is PingStop.Repeater && named == null && lookUp != null) {
            row.lookupRoute?.let { route ->
                HintLookupButton(
                    { lookUp(stop.hint.octets, route.map { it.octets }) },
                    Modifier.testTag(Tags.hintLookup(stop.hint.octets.hex())),
                )
            }
        }
    }
}

/** This phone and the peer, the path's two ends. */
@Composable
private fun EndName(text: String) {
    Text(text, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold, textAlign = TextAlign.Center)
}

/** A node with no name goes by its hint, as its page's title does. */
private fun peerTitle(peer: PeerSummary, names: DisplayNames): String =
    DisplayNames.given(peer) ?: if (peer.isCompanionRadio) names.companionRadio else isolated(peer.hint.text)

private fun Modifier.stopTag(stop: PingStop): Modifier = testTag(
    when (stop) {
        PingStop.ThisPhone -> Tags.RAIL_PHONE
        is PingStop.Repeater -> Tags.railRepeater(stop.hint.octets.hex())
        PingStop.Peer -> Tags.RAIL_PEER
    },
)

/**
 * The gap between two stops: each rail in its style, a hop on either rail
 * with its reading beside it, a lost stretch's count, the way out's
 * question mark when the peer did not report it, and the broken mark when
 * nothing came back.
 */
@Composable
private fun GapRow(layout: TwoWayLayout, gap: Int, peer: PeerSummary, names: DisplayNames, colors: RailColors) {
    val hops = layout.hops(gap)
    val out = hops.firstOrNull { it.direction == PingDirection.Out }
    val back = hops.firstOrNull { it.direction == PingDirection.Back }
    val outLost = layout.route.outLost?.takeIf { layout.route.outReported && !layout.pending && it.toRow == gap }
    val backLost = layout.route.backLost?.takeIf { !layout.pending && it.fromRow + 1 == gap }
    val unreported = !layout.pending && !layout.route.outReported && gap == layout.rows.size / 2
    val brokenHere = layout.broken && gap == 1
    val minHeight = when {
        layout.pending -> 64.dp
        out != null || back != null -> 44.dp
        outLost != null || backLost != null || unreported -> 32.dp
        else -> 12.dp
    }
    Box(
        Modifier
            .fillMaxWidth()
            .height(IntrinsicSize.Min)
            .heightIn(min = minHeight)
            .drawBehind {
                for (direction in PingDirection.entries) {
                    railLine(railX(direction), 0f, size.height, colors.of(direction), layout.railStyle(direction, gap))
                }
            },
    ) {
        Row(Modifier.fillMaxWidth().fillMaxHeight(), verticalAlignment = Alignment.CenterVertically) {
            Box(Modifier.weight(1f)) {
                when {
                    out != null -> HopMark(out, layout, peer, names, colors.out)
                    unreported -> UnreportedMark(colors.out)
                    outLost != null -> LostLabel(outLost.unnamed, PingDirection.Out)
                }
            }
            if (brokenHere) {
                Icon(
                    painterResource(R.drawable.ic_cancel),
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.error,
                    modifier = Modifier
                        .testTag(Tags.RAIL_LEG)
                        .then(brokenSemantics())
                        .size(20.dp)
                        .background(MaterialTheme.colorScheme.surface, CircleShape),
                )
            }
            Box(Modifier.weight(1f), contentAlignment = Alignment.CenterEnd) {
                when {
                    back != null -> HopMark(back, layout, peer, names, colors.back)
                    backLost != null -> LostLabel(backLost.unnamed, PingDirection.Back)
                }
            }
        }
    }
}

@Composable
private fun brokenSemantics(): Modifier {
    val noPath = stringResource(R.string.path_no_path)
    return Modifier.clearAndSetSemantics { contentDescription = noPath }
}

/**
 * One hop: its triangle on its rail and its reading beside it, toward the
 * middle. One TalkBack node: which way, its number, who heard it, how.
 */
@Composable
private fun HopMark(hop: PingHop, layout: TwoWayLayout, peer: PeerSummary, names: DisplayNames, color: Color) {
    val spoken = hopSpoken(hop, layout, peer, names)
    val triangle = @Composable {
        Box(Modifier.width(RAIL), contentAlignment = Alignment.Center) { HopTriangle(hop.direction, color, number = hop.number) }
    }
    Row(
        // The tag first: what follows clearAndSetSemantics is cleared with the children.
        Modifier.testTag(Tags.pingHop(hop.direction, hop.number)).clearAndSetSemantics { contentDescription = spoken },
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (hop.direction == PingDirection.Out) {
            triangle()
            // Weighted, so the triangle is measured first and keeps its width when the reading wraps.
            Reading(hop.reading, Alignment.Start, Modifier.weight(1f, fill = false).padding(start = 4.dp, end = 8.dp))
        } else {
            Reading(hop.reading, Alignment.End, Modifier.weight(1f, fill = false).padding(start = 8.dp, end = 4.dp))
            triangle()
        }
    }
}

/** A reading on two lines, strength then signal-to-noise, with the bars beside the strength on the rail's side. */
@Composable
private fun Reading(reading: PingReading, alignment: Alignment.Horizontal, modifier: Modifier) {
    val resources = LocalResources.current
    val locale = LocalConfiguration.current.locales[0]
    val style = MaterialTheme.typography.labelMedium
    val quiet = MaterialTheme.colorScheme.onSurfaceVariant
    val barsFirst = alignment == Alignment.Start
    // Wrapped lines hug the triangle, on whichever side its rail is. Left and
    // Right, not Start and End: those follow the reading's own text, which is
    // left-to-right even in a right-to-left layout.
    val railOnLeft = barsFirst == (LocalLayoutDirection.current == LayoutDirection.Ltr)
    val textAlign = if (railOnLeft) TextAlign.Left else TextAlign.Right
    Column(modifier, horizontalAlignment = alignment) {
        when (reading) {
            is PingReading.Heard -> {
                val bars = SignalPresentation.bars(reading.rssiDbm, reading.snrCentibels)
                val strength = reading.rssiDbm?.let { SignalPresentation.rssiText(resources, it, locale) }
                val noise = reading.snrCentibels?.let { SignalPresentation.snrText(resources, it, locale) }
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    if (barsFirst) SignalBars(bars)
                    // Weighted, so the bars are measured first and keep their width when the text wraps.
                    Text(
                        strength ?: noise.orEmpty(),
                        style = style,
                        fontWeight = FontWeight.Medium,
                        textAlign = textAlign,
                        modifier = Modifier.weight(1f, fill = false),
                    )
                    if (!barsFirst) SignalBars(bars)
                }
                if (strength != null && noise != null) {
                    Text(noise, style = MaterialTheme.typography.labelSmall, color = quiet, textAlign = textAlign)
                }
            }
            PingReading.Bridged -> Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                val link = @Composable {
                    Icon(painterResource(R.drawable.ic_link), contentDescription = null, tint = quiet, modifier = Modifier.size(14.dp))
                }
                if (barsFirst) link()
                Text(stringResource(R.string.path_bridged), style = style, color = quiet, textAlign = textAlign, modifier = Modifier.weight(1f, fill = false))
                if (!barsFirst) link()
            }
            PingReading.NoReading -> Unit
        }
    }
}

/** "Out, hop 2, heard by Spencer Butte. −110 decibel-milliwatts, …" */
@Composable
private fun hopSpoken(hop: PingHop, layout: TwoWayLayout, peer: PeerSummary, names: DisplayNames): String {
    val receiver = stopSpoken(layout, hop.heardBy, peer, names)
    val reading = when (val reading = hop.reading) {
        is PingReading.Heard -> SignalPresentation.readingSpoken(
            LocalResources.current,
            reading.rssiDbm,
            reading.snrCentibels,
            LocalConfiguration.current.locales[0],
        ) ?: stringResource(R.string.ping_no_reading)
        PingReading.Bridged -> stringResource(R.string.path_bridged)
        PingReading.NoReading -> stringResource(R.string.ping_no_reading)
    }
    val number = hop.number
    return when (hop.direction) {
        PingDirection.Out -> if (number != null) {
            stringResource(R.string.ping_hop_out_spoken, number, receiver, reading)
        } else {
            stringResource(R.string.ping_hop_out_spoken_unnumbered, receiver, reading)
        }
        PingDirection.Back -> if (number != null) {
            stringResource(R.string.ping_hop_back_spoken, number, receiver, reading)
        } else {
            stringResource(R.string.ping_hop_back_spoken_unnumbered, receiver, reading)
        }
    }
}

/** A stop as a hop's receiver is read: its name, else its hint. */
@Composable
private fun stopSpoken(layout: TwoWayLayout, index: Int, peer: PeerSummary, names: DisplayNames): String =
    when (val stop = layout.rows.getOrNull(index)?.stop) {
        PingStop.ThisPhone, null -> stringResource(R.string.path_this_phone)
        PingStop.Peer -> DisplayNames.given(peer)?.let(::userIsolated) ?: peerTitle(peer, names)
        is PingStop.Repeater -> layout.name(index)?.let { userIsolated(names.peer(it)) }
            ?: stringResource(R.string.repeater_hint_row, isolated(stop.hint.text))
    }

/** A stretch a trace lost: its unnamed repeaters counted, or "Unknown path" when nothing counted them. */
@Composable
private fun LostLabel(unnamed: Int?, direction: PingDirection) {
    val text = unnamed?.takeIf { it > 0 }?.let { pluralStringResource(R.plurals.path_unnamed_repeaters, it, it) }
        ?: stringResource(R.string.path_unknown)
    Text(
        text,
        style = MaterialTheme.typography.labelMedium,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = Modifier
            .padding(horizontal = RAIL + 4.dp, vertical = 4.dp)
            .testTag(if (direction == PingDirection.Out) Tags.PING_LOST_OUT else Tags.PING_LOST_BACK),
    )
}

/** The question mark on the way out's rail when the peer did not say how the ping reached it. */
@Composable
private fun UnreportedMark(color: Color) {
    val spoken = stringResource(R.string.ping_out_not_reported)
    Box(
        Modifier.width(RAIL).testTag(Tags.PING_OUT_UNREPORTED).clearAndSetSemantics { contentDescription = spoken },
        contentAlignment = Alignment.Center,
    ) {
        Box(
            Modifier
                .size(20.dp)
                .background(MaterialTheme.colorScheme.surfaceContainerLow, CircleShape)
                .border(1.5.dp, color, CircleShape),
            contentAlignment = Alignment.Center,
        ) {
            Text(
                // A mark, not a word: the same in every language, as its spoken label says.
                stringResource(R.string.ping_out_unreported_mark),
                style = MaterialTheme.typography.labelSmall,
                color = color,
            )
        }
    }
}

/**
 * A hop's triangle, pointing the way it was sent: down for out, up for
 * back, whatever the layout direction. [number], when given, sits in its
 * wide end. It grows with the text a little, so its number stays inside.
 */
@Composable
fun HopTriangle(direction: PingDirection, color: Color, side: Dp = 22.dp, number: Int? = null, modifier: Modifier = Modifier) {
    val scale = LocalDensity.current.fontScale.coerceIn(1f, MAX_TRIANGLE_SCALE)
    val drawn = side * scale
    Box(modifier.size(drawn), contentAlignment = Alignment.Center) {
        Canvas(Modifier.size(drawn)) { drawTriangle(direction, color) }
        if (number != null) {
            val locale = LocalConfiguration.current.locales[0]
            val fontSize = with(LocalDensity.current) { (drawn * 0.42f).toSp() }
            Text(
                android.icu.text.NumberFormat.getIntegerInstance(locale).format(number.toLong()),
                style = MaterialTheme.typography.labelSmall.copy(fontSize = fontSize, lineHeight = fontSize),
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.surface,
                modifier = Modifier.offset(y = if (direction == PingDirection.Out) -drawn / 7 else drawn / 7),
            )
        }
    }
}

private const val MAX_TRIANGLE_SCALE = 1.3f

/** Drawn in the canvas's own coordinates, which the layout direction never mirrors. */
private fun DrawScope.drawTriangle(direction: PingDirection, color: Color) {
    val path = Path().apply {
        if (direction == PingDirection.Out) {
            moveTo(0f, 0f)
            lineTo(size.width, 0f)
            lineTo(size.width / 2, size.height)
        } else {
            moveTo(size.width / 2, 0f)
            lineTo(size.width, size.height)
            lineTo(0f, size.height)
        }
        close()
    }
    drawPath(path, color)
}

/** Where [direction]'s rail runs: out at the start edge, back at the end edge. */
private fun DrawScope.railX(direction: PingDirection): Float {
    val half = RAIL.toPx() / 2
    val atLeft = (direction == PingDirection.Out) == (layoutDirection == LayoutDirection.Ltr)
    return if (atLeft) half else size.width - half
}

private fun DrawScope.railLine(x: Float, from: Float, to: Float, color: Color, style: RailStyle) {
    if (to <= from) return
    drawLine(
        color = color,
        start = Offset(x, from),
        end = Offset(x, to),
        strokeWidth = STROKE.toPx(),
        pathEffect = if (style == RailStyle.Dotted) PathEffect.dashPathEffect(floatArrayOf(2.dp.toPx(), 4.dp.toPx())) else null,
    )
}
