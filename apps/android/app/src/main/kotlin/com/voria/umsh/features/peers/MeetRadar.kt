package com.voria.umsh.features.peers

import androidx.annotation.StringRes
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.FastOutLinearInEasing
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.LinearOutSlowInEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.runtime.State
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.keyframes
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.absoluteOffset
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.requiredSize
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.key
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.layout.layout
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.disabled
import androidx.compose.ui.semantics.isTraversalGroup
import androidx.compose.ui.semantics.onClick
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.semantics.traversalIndex
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Constraints
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.dp
import com.voria.umsh.R
import com.voria.umsh.app.Tags
import com.voria.umsh.app.meetDeviceId
import com.voria.umsh.designsystem.layoutStartAlign
import com.voria.umsh.models.MeetExchange
import kotlin.math.cos
import kotlin.math.roundToInt
import kotlin.math.sin

/**
 * Add peer's radar (`docs/ux/src/apps/import-discovery-sharing.md`, Meet
 * in person): this phone in the middle wearing its color for this visit,
 * and the devices that have Add peer open around it, each at an angle it
 * keeps while listed and nearer the middle the nearer it seems. Tapping a
 * device asks, accepts or withdraws, as [MeetGesture] decides from
 * [exchange]; a device that asked bounces until it is tapped or gives up,
 * and glows instead with motion reduced. Inactive, without a radio, the
 * rings are dashed and nothing is listed.
 *
 * The rings take the room they are given, less [RADAR_PADDING] above and
 * below for the names under the devices, up to [maxDiameter].
 */
@Composable
fun MeetRadar(
    ownColor: Int?,
    ownModel: Int,
    active: Boolean,
    entries: List<MeetRadarEntry>,
    exchange: MeetExchange?,
    onTap: (Long) -> Unit,
    reducedMotion: Boolean,
    modifier: Modifier = Modifier,
    maxDiameter: Dp = MeetRadarLayout.LargestDiameter,
) {
    val shown = if (active) entries else emptyList()
    val placement = remember { RadarPlacement() }
    val placed = remember(shown.map { it.id }) { placement.update(shown) }
    BoxWithConstraints(modifier, contentAlignment = Alignment.Center) {
        val room = if (constraints.hasBoundedHeight) maxHeight - RADAR_PADDING * 2 else maxDiameter
        val diameter = minOf(maxWidth, room, maxDiameter).coerceAtLeast(0.dp)
        Box(
            Modifier
                .padding(vertical = RADAR_PADDING)
                .size(diameter)
                .semantics { isTraversalGroup = true }
                .testTag(Tags.MEET_RADAR),
            contentAlignment = Alignment.Center,
        ) {
            Rings(active, Modifier.matchParentSize())
            You(ownColor.takeIf { active }, ownModel)
            val radius = diameter / 2
            placed.departed.forEach { departed ->
                key(departed.entry.id, LEAVING) { Leaving(departed, radius, reducedMotion) }
            }
            // Askers last, so they are drawn over the rest and win an overlapping tap.
            val (asking, rest) = shown.partition { it.role == MeetRadarRole.Asking }
            (rest + asking).forEach { entry ->
                key(entry.id) {
                    val angle = placed.angles[entry.id] ?: MeetRadarLayout.preferredAngle(entry.id)
                    RadarDevice(entry, angle, radius, exchange, reducedMotion, onTap)
                }
            }
        }
    }
}

/** The 24 dp above and below the rings that a radar takes. */
val RADAR_PADDING = 24.dp

/**
 * Where the radar's devices sit, kept across recompositions: the angles
 * of the devices listed, and the devices that just left, drawn going.
 */
private class RadarPlacement {
    private var angles: Map<Long, Double> = emptyMap()
    private var listed: List<MeetRadarEntry> = emptyList()

    fun update(entries: List<MeetRadarEntry>): Placed {
        val next = MeetRadarLayout.place(angles, entries.map { it.id })
        val departed = listed.filter { it.id !in next }.mapNotNull { gone -> angles[gone.id]?.let { Departed(gone, it) } }
        angles = next
        listed = entries
        return Placed(next, departed)
    }
}

private class Placed(val angles: Map<Long, Double>, val departed: List<Departed>)

private class Departed(val entry: MeetRadarEntry, val angle: Double)

/** Where a device at [angle] sits, [radius] from the middle, as an offset of its hit circle's top start. */
private fun Modifier.onRadar(angle: Double, radius: Dp, nearness: Int?): Modifier = absoluteOffset {
    val radians = Math.toRadians(angle)
    val distance = radius.toPx() * MeetRadarLayout.radiusFraction(nearness)
    // Absolute, so a right-to-left layout never mirrors where a device sits.
    IntOffset((distance * cos(radians)).roundToInt(), (distance * sin(radians)).roundToInt())
}

/** The rings: a wash and three rings in the primary color, or dashed and gray without a radio. Says nothing. */
@Composable
private fun Rings(active: Boolean, modifier: Modifier) {
    val primary = MaterialTheme.colorScheme.primary
    val idle = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.45f)
    Canvas(modifier) {
        val radius = size.minDimension / 2
        if (active) {
            drawCircle(Brush.radialGradient(listOf(primary.copy(alpha = 0.10f), primary.copy(alpha = 0.02f)), center, radius), radius)
            RING_FRACTIONS.zip(RING_ALPHAS).forEach { (fraction, alpha) ->
                drawCircle(primary.copy(alpha = alpha), radius * fraction - 0.65.dp.toPx(), style = Stroke(1.3.dp.toPx()))
            }
        } else {
            val dashes = PathEffect.dashPathEffect(floatArrayOf(4.dp.toPx(), 6.dp.toPx()))
            RING_FRACTIONS.forEach { fraction ->
                drawCircle(idle, radius * fraction - 0.6.dp.toPx(), style = Stroke(1.2.dp.toPx(), pathEffect = dashes))
            }
        }
    }
}

/** This phone, in the middle: its glyph, gray until its session is up, and "You" under it. */
@Composable
private fun You(ownColor: Int?, ownModel: Int) {
    val description = ownColor?.let { stringResource(R.string.meet_you_description, meetColorName(it)) } ?: stringResource(R.string.meet_you)
    Box(
        Modifier
            .testTag(Tags.MEET_YOU)
            .clearAndSetSemantics {
                contentDescription = description
                traversalIndex = -1f
            },
        contentAlignment = Alignment.Center,
    ) {
        RingedGlyph(ownColor ?: IDLE_GRAY, ownModel, OWN_DIAMETER)
        Text(
            stringResource(R.string.meet_you),
            style = MaterialTheme.typography.labelLarge,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            maxLines = 1,
            modifier = Modifier.hangBelow(OWN_DIAMETER / 2 + HALO + NAME_GAP),
        )
    }
}

/**
 * One device on the radar, drawn for its part in the exchange, its model
 * under it. The whole of its 70 dp circle takes the tap. Fades and grows
 * in as it arrives, unless motion is reduced.
 */
@Composable
private fun RadarDevice(entry: MeetRadarEntry, angle: Double, radius: Dp, exchange: MeetExchange?, reducedMotion: Boolean, onTap: (Long) -> Unit) {
    val words = meetDeviceWords(entry, exchange)
    val arrival = remember { Animatable(if (reducedMotion) 1f else 0f) }
    LaunchedEffect(Unit) { arrival.animateTo(1f, tween(ARRIVAL_MS)) }
    val tap = { onTap(entry.id) }
    Box(
        Modifier
            .onRadar(angle, radius, entry.device.nearness)
            .size(HIT_DIAMETER)
            .graphicsLayer {
                alpha = arrival.value
                scaleX = 0.6f + 0.4f * arrival.value
                scaleY = scaleX
            }
            .meetDevice(entry.id, words, traversal = if (entry.role == MeetRadarRole.Asking) 0f else 1f, onTap = tap),
        contentAlignment = Alignment.Center,
    ) {
        RoleGlyph(entry, reducedMotion)
        Text(
            meetModelName(entry.device.model),
            style = MaterialTheme.typography.labelLarge,
            fontWeight = FontWeight.SemiBold,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.hangBelow(DEVICE_DIAMETER / 2 + HALO + NAME_GAP).widthIn(max = NAME_WIDTH),
        )
        Box(Modifier.matchParentSize().clip(CircleShape).clickable(enabled = words.gesture !is MeetGesture.Ignore, role = Role.Button, onClick = tap))
    }
}

/** A device that just left the radar, shrinking and fading where it was; nothing at all with motion reduced. */
@Composable
private fun Leaving(departed: Departed, radius: Dp, reducedMotion: Boolean) {
    if (reducedMotion) return
    val going = remember { Animatable(1f) }
    LaunchedEffect(Unit) { going.animateTo(0f, tween(ARRIVAL_MS)) }
    Box(
        Modifier
            .onRadar(departed.angle, radius, departed.entry.device.nearness)
            .size(HIT_DIAMETER)
            .graphicsLayer {
                alpha = going.value
                scaleX = 0.6f + 0.4f * going.value
                scaleY = scaleX
            }
            .clearAndSetSemantics {},
        contentAlignment = Alignment.Center,
    ) {
        RingedGlyph(departed.entry.device.colorRgb, departed.entry.device.model, DEVICE_DIAMETER)
    }
}

/** A device's glyph as its part in the exchange draws it. */
@Composable
private fun RoleGlyph(entry: MeetRadarEntry, reducedMotion: Boolean) {
    val device = entry.device
    when (entry.role) {
        MeetRadarRole.Listed -> RingedGlyph(device.colorRgb, device.model, DEVICE_DIAMETER)
        MeetRadarRole.Asking -> if (reducedMotion) GlowingGlyph(entry) else BouncingGlyph(entry)
        MeetRadarRole.Awaited -> AwaitedGlyph(entry, reducedMotion)
    }
}

/**
 * A device that asked: a burst of hops, a pause of about two seconds, and
 * again, for as long as it asks. Where it rests is ringed dashed in its
 * color, wider than the glyph's halo, so it reads as asking between hops
 * too. The lift is read only where the layer is drawn, so nothing is
 * composed again for it.
 */
@Composable
private fun BouncingGlyph(entry: MeetRadarEntry) {
    val color = meetColor(entry.device.colorRgb)
    val lift: State<Float> = rememberInfiniteTransition(label = "bounce").animateFloat(
        initialValue = 0f,
        targetValue = 0f,
        animationSpec = infiniteRepeatable(
            keyframes {
                durationMillis = BOUNCE_PERIOD_MS
                0f at 0 using LinearOutSlowInEasing
                22f at 170 using FastOutLinearInEasing
                0f at 340 using LinearOutSlowInEasing
                18f at 500 using FastOutLinearInEasing
                0f at 660 using LinearOutSlowInEasing
                12f at 800 using FastOutSlowInEasing
                0f at 1000
            },
            RepeatMode.Restart,
        ),
        label = "lift",
    )
    Box(contentAlignment = Alignment.Center) {
        Canvas(Modifier.requiredSize(RESTING_DIAMETER)) {
            val radius = size.minDimension / 2
            drawCircle(color.copy(alpha = 0.22f), radius)
            drawCircle(
                color.copy(alpha = 0.9f),
                radius - 1.dp.toPx(),
                style = Stroke(2.dp.toPx(), pathEffect = PathEffect.dashPathEffect(floatArrayOf(3.dp.toPx(), 4.dp.toPx()))),
            )
        }
        RingedGlyph(
            entry.device.colorRgb,
            entry.device.model,
            DEVICE_DIAMETER,
            Modifier.graphicsLayer { translationY = -lift.value.dp.toPx() },
        )
    }
}

/** A device that asked, with motion reduced: a steady glow in its color. */
@Composable
private fun GlowingGlyph(entry: MeetRadarEntry) {
    val color = meetColor(entry.device.colorRgb)
    Box(contentAlignment = Alignment.Center) {
        Canvas(Modifier.requiredSize(DEVICE_DIAMETER * 2)) {
            val reach = DEVICE_DIAMETER.toPx()
            drawCircle(
                Brush.radialGradient(0.4f to color.copy(alpha = 0.85f), 1f to color.copy(alpha = 0f), center = center, radius = reach),
                reach,
            )
            drawCircle(color.copy(alpha = 0.5f), reach * 0.8f, style = Stroke(2.dp.toPx()))
        }
        RingedGlyph(entry.device.colorRgb, entry.device.model, DEVICE_DIAMETER + 8.dp)
    }
}

/**
 * A device this phone asked, or is in an attempt with: an arc in the
 * primary color turning around it once every 1.2 s, still at the top with
 * motion reduced. The turn is read only where the arc is drawn.
 */
@Composable
private fun AwaitedGlyph(entry: MeetRadarEntry, reducedMotion: Boolean) {
    val primary = MaterialTheme.colorScheme.primary
    val turn: State<Float>? = if (reducedMotion) {
        null
    } else {
        rememberInfiniteTransition(label = "awaited").animateFloat(
            initialValue = 0f,
            targetValue = 360f,
            animationSpec = infiniteRepeatable(tween(AWAITED_TURN_MS, easing = LinearEasing)),
            label = "turn",
        )
    }
    Box(contentAlignment = Alignment.Center) {
        Canvas(Modifier.requiredSize(DEVICE_DIAMETER + 16.dp + AWAITED_STROKE)) {
            val stroke = AWAITED_STROKE.toPx()
            val ring = (DEVICE_DIAMETER + 16.dp).toPx()
            val topLeft = Offset((size.width - ring) / 2, (size.height - ring) / 2)
            drawCircle(primary.copy(alpha = 0.22f), ring / 2, style = Stroke(stroke))
            drawArc(
                primary,
                startAngle = -90f + (turn?.value ?: 0f),
                sweepAngle = 120f,
                useCenter = false,
                topLeft = topLeft,
                size = Size(ring, ring),
                style = Stroke(stroke, cap = StrokeCap.Round),
            )
        }
        RingedGlyph(entry.device.colorRgb, entry.device.model, DEVICE_DIAMETER)
    }
}

/**
 * The radar's place in a crowd or at large text: a row per device, those
 * asking tinted in their colors, a spinner beside the one this phone is
 * waiting for. Read and tapped as the radar's devices are.
 */
@Composable
fun MeetDeviceList(entries: List<MeetRadarEntry>, exchange: MeetExchange?, onTap: (Long) -> Unit, modifier: Modifier = Modifier) {
    Column(
        modifier
            .fillMaxWidth()
            .semantics { isTraversalGroup = true }
            .testTag(Tags.MEET_LIST),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        entries.forEach { entry ->
            key(entry.id) { DeviceRow(entry, exchange, onTap) }
        }
    }
}

@Composable
private fun DeviceRow(entry: MeetRadarEntry, exchange: MeetExchange?, onTap: (Long) -> Unit) {
    val words = meetDeviceWords(entry, exchange)
    val tap = { onTap(entry.id) }
    val background = if (entry.role == MeetRadarRole.Asking) {
        meetColor(entry.device.colorRgb).copy(alpha = 0.22f)
    } else {
        MaterialTheme.colorScheme.surfaceContainer
    }
    Row(
        Modifier
            .fillMaxWidth()
            .heightIn(min = 64.dp)
            .clip(RoundedCornerShape(12.dp))
            .background(background)
            .clickable(enabled = words.gesture !is MeetGesture.Ignore, role = Role.Button, onClick = tap)
            .meetDevice(entry.id, words, traversal = if (entry.role == MeetRadarRole.Asking) 0f else 1f, onTap = tap)
            .padding(horizontal = 16.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        MeetGlyph(entry.device.colorRgb, entry.device.model)
        // At the layout's start whatever script the name is in (open decision "Names in right-to-left layouts").
        Text(
            meetModelName(entry.device.model),
            style = MaterialTheme.typography.bodyLarge.copy(textAlign = layoutStartAlign()),
            fontWeight = FontWeight.SemiBold,
            modifier = Modifier.weight(1f),
        )
        when (entry.role) {
            MeetRadarRole.Awaited -> CircularProgressIndicator(Modifier.size(24.dp), strokeWidth = 3.dp)
            MeetRadarRole.Asking, MeetRadarRole.Listed -> entry.device.nearness?.let { MeetNearness(it) }
        }
    }
}

/** What TalkBack reads of a device, and what a tap on it does now. */
private class MeetDeviceWords(val description: String, val state: String?, val gesture: MeetGesture, val action: String?)

@Composable
private fun meetDeviceWords(entry: MeetRadarEntry, exchange: MeetExchange?): MeetDeviceWords {
    val device = entry.device
    val description = stringResource(R.string.meet_device_description, meetModelName(device.model), meetColorName(device.colorRgb))
    val state = when (entry.role) {
        MeetRadarRole.Listed -> null
        MeetRadarRole.Asking -> stringResource(R.string.meet_state_asking)
        MeetRadarRole.Awaited -> stringResource(R.string.meet_state_waiting)
    }
    val gesture = exchange?.let { MeetGesture.forTap(entry.id, it) } ?: MeetGesture.Ignore
    val action = when (gesture) {
        is MeetGesture.Ask -> stringResource(if (entry.role == MeetRadarRole.Asking) R.string.meet_accept_action else R.string.meet_ask_action)
        MeetGesture.Withdraw -> stringResource(R.string.meet_withdraw_action)
        MeetGesture.Ignore -> null
    }
    return MeetDeviceWords(description, state, gesture, action)
}

/**
 * One device as TalkBack and the tests see it: its model and color, what
 * it is doing, and the tap's action, or disabled while a tap would do
 * nothing. The tag sits before the semantics, which replace everything
 * inside them.
 */
private fun Modifier.meetDevice(id: Long, words: MeetDeviceWords, traversal: Float, onTap: () -> Unit): Modifier =
    testTag(Tags.MEET_DEVICE).clearAndSetSemantics {
        meetDeviceId = id
        contentDescription = words.description
        words.state?.let { stateDescription = it }
        role = Role.Button
        traversalIndex = traversal
        if (words.action != null) {
            onClick(label = words.action) {
                onTap()
                true
            }
        } else {
            disabled()
        }
    }

/** A glyph inside a halo of the page's color, so it stands off the rings behind it. */
@Composable
private fun RingedGlyph(colorRgb: Int, model: Int, diameter: Dp, modifier: Modifier = Modifier) {
    Box(
        modifier
            .requiredSize(diameter + HALO * 2)
            .background(MaterialTheme.colorScheme.surface, CircleShape),
        contentAlignment = Alignment.Center,
    ) {
        MeetGlyph(colorRgb, model, diameter = diameter)
    }
}

/**
 * Lays this out [gap] below the middle of the box it is in, taking no
 * room of its own there: a name hung under a glyph, centered on it.
 */
private fun Modifier.hangBelow(gap: Dp): Modifier = layout { measurable, constraints ->
    val placeable = measurable.measure(Constraints(maxWidth = Constraints.Infinity, maxHeight = constraints.maxHeight))
    layout(placeable.width, 0) { placeable.place(0, gap.roundToPx()) }
}

/** A session color, `0xRRGGBB`, as Compose draws it. */
private fun meetColor(rgb: Int): Color = Color(0xFF000000.toInt() or (rgb and 0xFFFFFF))

/** A session color as TalkBack names it ([MeetColorName]), such as "blue". */
@Composable
fun meetColorName(rgb: Int): String = stringResource(MeetColorName.of(rgb).label)

@get:StringRes
private val MeetColorName.label: Int
    get() = when (this) {
        MeetColorName.Red -> R.string.meet_color_red
        MeetColorName.Orange -> R.string.meet_color_orange
        MeetColorName.Yellow -> R.string.meet_color_yellow
        MeetColorName.Green -> R.string.meet_color_green
        MeetColorName.Teal -> R.string.meet_color_teal
        MeetColorName.Blue -> R.string.meet_color_blue
        MeetColorName.Purple -> R.string.meet_color_purple
        MeetColorName.Pink -> R.string.meet_color_pink
        MeetColorName.Gray -> R.string.meet_color_gray
    }

private val RING_FRACTIONS = listOf(0.39f, 0.69f, 1f)
private val RING_ALPHAS = listOf(0.30f, 0.20f, 0.12f)
private val OWN_DIAMETER = 64.dp
private val DEVICE_DIAMETER = 54.dp
private val HIT_DIAMETER = 70.dp
private val HALO = 3.dp
/** An asker's resting spot: its halo plus a 6 dp band of its color all around. */
private val RESTING_DIAMETER = DEVICE_DIAMETER + HALO * 2 + 12.dp
private val NAME_GAP = 4.dp
private val NAME_WIDTH = 72.dp
private val AWAITED_STROKE = 3.5.dp
private const val IDLE_GRAY = 0x8E8E93
private const val ARRIVAL_MS = 200
private const val BOUNCE_PERIOD_MS = 3000
private const val AWAITED_TURN_MS = 1200
private const val LEAVING = "leaving"
