package com.voria.umsh.features.peers

import androidx.annotation.StringRes
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.animation.scaleOut
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.requiredSize
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.layout.Layout
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Constraints
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.voria.umsh.R
import com.voria.umsh.app.Tags
import com.voria.umsh.designsystem.LiveStatus
import com.voria.umsh.designsystem.annotatedStringResource
import com.voria.umsh.designsystem.rememberReducedMotion
import com.voria.umsh.designsystem.userIsolated
import com.voria.umsh.models.MeetDevice
import com.voria.umsh.models.MeetExchange
import kotlin.coroutines.cancellation.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * Meet in person (`docs/ux/src/apps/import-discovery-sharing.md`): the
 * radar of devices that have Add peer open too, and the line that says
 * what to do next. Tapping a device is the whole exchange's gesture
 * ([ExchangeHost.tap]); each device that asks bounces until it is tapped
 * or gives up, with no dialog to answer. Why an attempt or this phone's
 * ask ended shows over the radar for a few seconds; after an attempt,
 * the radar then opens again under a fresh key. Past six devices, or at
 * large text, the radar gives way to a list. Without a radio carrying
 * this phone the rings are dashed, with Connect radio ([onConnectRadio])
 * when there is somewhere to connect one.
 *
 * The radar takes whatever height of [viewportHeight] the rest of the
 * section and [below] (the page's other ways) leave it, between
 * [MeetRadarLayout.SmallestDiameter] and [MeetRadarLayout.LargestDiameter];
 * below the smallest, the page scrolls.
 */
@Composable
fun MeetInPersonSection(
    exchange: ExchangeHost,
    viewportHeight: Dp,
    onConnectRadio: (() -> Unit)?,
    modifier: Modifier = Modifier,
    below: @Composable () -> Unit,
) {
    val meet by exchange.meet.collectAsStateWithLifecycle()
    val radioReady by exchange.carriesThisPhone.collectAsStateWithLifecycle(exchange.carriesThisPhoneNow())
    val reducedMotion = rememberReducedMotion()
    val entries = remember(meet) { MeetRadarContent.entries(meet) }
    val usesList = radioReady && (LocalDensity.current.fontScale >= LIST_FONT_SCALE || entries.size > RADAR_CAPACITY)

    // A tap's call is still running; another tap waits for it.
    var acting by remember { mutableStateOf(false) }
    // Why the last attempt or ask ended, while it shows: one slot for both.
    var notice by remember { mutableStateOf<MeetNotice?>(null) }
    // The ask ending last shown, so a rotation never shows it again; its seq is new with every ending.
    var shownAskEnd by rememberSaveable { mutableStateOf<Long?>(null) }
    // What TalkBack is told: a new asker, or a notice as it shows.
    var spoken by remember { mutableStateOf<Spoken?>(null) }

    val scope = rememberCoroutineScope()
    val tap: (Long) -> Unit = { id ->
        if (!acting) {
            acting = true
            scope.launch {
                try {
                    exchange.tap(id).await()
                } catch (error: CancellationException) {
                    throw error
                } catch (_: Exception) {
                    // The host logs it; the exchange stays where it was, so the radar still offers it.
                } finally {
                    acting = false
                }
            }
        }
    }

    NewAskers(entries, onAsker = { spoken = Spoken.Asker(it) })

    // An attempt that stays ended shows why over the radar, then the radar
    // opens again under a fresh key. Leaving the ending takes the notice
    // down; nothing shows while a tap's call runs, and the effect runs
    // again once it is done, in case the ending stayed.
    val endedReason = (meet?.exchange as? MeetExchange.Ended)?.reason
    val endedWith by rememberUpdatedState(meet?.device)
    LaunchedEffect(endedReason, acting) {
        if (endedReason == null || acting) {
            notice = null
            return@LaunchedEffect
        }
        delay(ENDING_SETTLE_MS)
        val shown = MeetRadarContent.notice(endedReason, endedWith)
        notice = shown
        spoken = Spoken.Notice(shown)
        delay(ENDING_SHOWN_MS)
        notice = null
        exchange.openAgain()
    }

    // An ask of this phone's that ended without an attempt beginning shows
    // why over the radar. The meet goes on, so nothing reopens. One already
    // shown is only taken down, if a recomposition cut its showing short;
    // so is one the core let go of (the meet closed or opened again).
    val askEnded by rememberUpdatedState(meet?.askEnded)
    var askNotice by remember { mutableStateOf<MeetNotice?>(null) }
    LaunchedEffect(meet?.askEnded?.seq) {
        val ended = askEnded
        if (ended == null) {
            if (askNotice != null && notice == askNotice) notice = null
            askNotice = null
            return@LaunchedEffect
        }
        val shown = MeetRadarContent.notice(ended.reason, ended.device)
        if (ended.seq != shownAskEnd) {
            shownAskEnd = ended.seq
            notice = shown
            askNotice = shown
            spoken = Spoken.Notice(shown)
        } else if (notice != shown) {
            return@LaunchedEffect
        }
        delay(ENDING_SHOWN_MS)
        if (notice == shown) notice = null
    }

    LaunchedEffect(spoken) {
        if (spoken != null) {
            delay(SPOKEN_MS)
            spoken = null
        }
    }

    val title: @Composable () -> Unit = { Title(spoken) }
    when {
        !radioReady -> RadarFit(
            viewportHeight = viewportHeight,
            modifier = modifier,
            top = title,
            radar = {
                MeetRadar(
                    ownColor = null,
                    ownModel = exchange.ownModel,
                    active = false,
                    entries = emptyList(),
                    exchange = null,
                    onTap = {},
                    reducedMotion = reducedMotion,
                    modifier = Modifier.fillMaxSize(),
                )
            },
            bottom = {
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Caption(AnnotatedString(stringResource(R.string.meet_no_radio)))
                    onConnectRadio?.let { connect ->
                        Button(onClick = connect, modifier = Modifier.padding(top = 12.dp).testTag(Tags.MEET_CONNECT_RADIO)) {
                            Text(stringResource(R.string.meet_connect_radio))
                        }
                    }
                    below()
                }
            },
        )
        usesList -> Column(modifier.fillMaxWidth()) {
            title()
            MeetDeviceList(entries, meet?.exchange, tap, Modifier.padding(horizontal = 16.dp, vertical = 12.dp))
            Caption(notice?.let { AnnotatedString(meetNoticeText(it)) } ?: captionText(MeetRadarContent.caption(entries, reducedMotion)))
            below()
        }
        else -> RadarFit(
            viewportHeight = viewportHeight,
            modifier = modifier,
            top = title,
            radar = {
                Box(Modifier.fillMaxSize(), contentAlignment = Alignment.TopCenter) {
                    MeetRadar(
                        ownColor = meet?.ownColorRgb,
                        ownModel = exchange.ownModel,
                        active = true,
                        entries = entries,
                        exchange = meet?.exchange,
                        onTap = tap,
                        reducedMotion = reducedMotion,
                        modifier = Modifier.fillMaxSize(),
                    )
                    Notice(notice)
                }
            },
            bottom = {
                Column {
                    Caption(captionText(MeetRadarContent.caption(entries, reducedMotion)))
                    below()
                }
            },
        )
    }
}

/** What the section tells TalkBack, once, as it happens. */
private sealed interface Spoken {
    data class Asker(val device: MeetDevice) : Spoken

    data class Notice(val notice: MeetNotice) : Spoken
}

/**
 * Each device that starts asking buzzes and is announced, once: the ones
 * already asking when the page opens, or when it is recreated, are taken
 * as seen.
 */
@Composable
private fun NewAskers(entries: List<MeetRadarEntry>, onAsker: (MeetDevice) -> Unit) {
    val haptics = LocalHapticFeedback.current
    val askers = entries.filter { it.role == MeetRadarRole.Asking }
    val ids = askers.map { it.id }
    var seen by rememberSaveable { mutableStateOf<List<Long>?>(null) }
    val current by rememberUpdatedState(askers)
    val announce by rememberUpdatedState(onAsker)
    LaunchedEffect(ids) {
        val before = seen
        seen = ids
        if (before == null) return@LaunchedEffect
        val fresh = current.filter { it.id !in before }
        if (fresh.isEmpty()) return@LaunchedEffect
        haptics.performHapticFeedback(HapticFeedbackType.Confirm)
        fresh.forEach { asker ->
            announce(asker.device)
            delay(ANNOUNCE_GAP_MS)
        }
    }
}

/**
 * The title, heading the section, and under it the section's one live
 * status: composed whether or not there is anything to say, invisible,
 * so each announcement is a change to the same node.
 */
@Composable
private fun Title(spoken: Spoken?) {
    Box(Modifier.fillMaxWidth().padding(horizontal = 16.dp), contentAlignment = Alignment.Center) {
        Text(
            stringResource(R.string.meet_title),
            style = MaterialTheme.typography.titleLarge,
            fontWeight = FontWeight.Bold,
            textAlign = TextAlign.Center,
            modifier = Modifier.padding(top = 16.dp).semantics { heading() },
        )
        LiveStatus(
            spoken?.let { spokenText(it) },
            color = Color.Transparent,
            modifier = Modifier.align(Alignment.BottomCenter).requiredSize(1.dp).testTag(Tags.MEET_STATUS),
        )
    }
}

@Composable
private fun spokenText(spoken: Spoken): String = when (spoken) {
    is Spoken.Asker -> meetKnownModelName(spoken.device.model)?.let { stringResource(R.string.meet_announce_asker, userIsolated(it)) }
        ?: stringResource(R.string.meet_announce_asker_unknown)
    is Spoken.Notice -> meetNoticeText(spoken.notice)
}

/**
 * The line under the radar. Measured at two lines whatever it says, so
 * the radar keeps its size as the line changes.
 */
@Composable
private fun Caption(text: AnnotatedString) {
    Text(
        text,
        style = MaterialTheme.typography.bodyMedium,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        textAlign = TextAlign.Center,
        minLines = 2,
        modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp).testTag(Tags.MEET_CAPTION),
    )
}

@Composable
private fun captionText(caption: MeetCaption): AnnotatedString = when (caption) {
    is MeetCaption.SeveralAsking -> AnnotatedString(
        stringResource(if (caption.reduced) R.string.meet_caption_several_reduced else R.string.meet_caption_several),
    )
    is MeetCaption.OneAsking -> AnnotatedString(
        meetKnownModelName(caption.device.model)?.let { stringResource(R.string.meet_caption_one, userIsolated(it)) }
            ?: stringResource(R.string.meet_caption_one_unknown),
    )
    is MeetCaption.Waiting -> AnnotatedString(
        meetKnownModelName(caption.device.model)?.let { stringResource(R.string.meet_caption_waiting, userIsolated(it)) }
            ?: stringResource(R.string.meet_caption_waiting_unknown),
    )
    // This screen's name, emphasized so it reads as a name, not a verb.
    MeetCaption.Empty -> annotatedStringResource(
        R.string.meet_caption_empty,
        styles = mapOf("screen" to SpanStyle(color = MaterialTheme.colorScheme.onSurface, fontWeight = FontWeight.SemiBold)),
    )
    MeetCaption.PickColor -> AnnotatedString(stringResource(R.string.meet_caption_pick))
}

/** Why an attempt or an ask ended, naming the other device's model when this app knows it. */
@Composable
private fun meetNoticeText(notice: MeetNotice): String = when (notice) {
    is MeetNotice.Declined -> namedOrNot(notice.device, R.string.meet_notice_declined, R.string.meet_notice_declined_unknown)
    is MeetNotice.Busy -> namedOrNot(notice.device, R.string.meet_notice_busy, R.string.meet_notice_busy_unknown)
    is MeetNotice.Left -> namedOrNot(notice.device, R.string.meet_notice_left, R.string.meet_notice_left_unknown)
    MeetNotice.TimedOut -> stringResource(R.string.meet_notice_timed_out)
    MeetNotice.CodesDiffer -> stringResource(R.string.meet_notice_codes_differ)
    MeetNotice.NotExchanged -> stringResource(R.string.meet_notice_not_exchanged)
}

/** [named] with [device]'s model in it, or [unknown] for no device or a model this app does not know. */
@Composable
private fun namedOrNot(device: MeetDevice?, @StringRes named: Int, @StringRes unknown: Int): String {
    val name = device?.let { meetKnownModelName(it.model) }
    return if (name != null) stringResource(named, userIsolated(name)) else stringResource(unknown)
}

/**
 * The notice over the radar's top: a capsule raised off the rings, seen
 * only; the section's live status says it.
 */
@Composable
private fun Notice(notice: MeetNotice?) {
    // The last notice shown, kept while it fades out.
    val held = remember { HeldNotice() }
    if (notice != null) held.notice = notice
    AnimatedVisibility(
        visible = notice != null,
        enter = fadeIn() + scaleIn(initialScale = 0.9f),
        exit = fadeOut() + scaleOut(targetScale = 0.9f),
        // At the rings' top edge, below the radar's own margin, clear of the title.
        modifier = Modifier.padding(start = 16.dp, top = RADAR_PADDING, end = 16.dp),
    ) {
        Surface(
            shape = CircleShape,
            color = MaterialTheme.colorScheme.surfaceContainerHigh,
            tonalElevation = 3.dp,
            shadowElevation = 2.dp,
            modifier = Modifier.testTag(Tags.MEET_NOTICE).clearAndSetSemantics {},
        ) {
            held.notice?.let { shown ->
                Text(
                    meetNoticeText(shown),
                    style = MaterialTheme.typography.titleSmall,
                    textAlign = TextAlign.Center,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 10.dp),
                )
            }
        }
    }
}

/** What a fading notice still shows; not state, since only the next composition reads it. */
private class HeldNotice {
    var notice: MeetNotice? = null
}

/**
 * [top], the radar, then [bottom], with the radar as large as the
 * [viewportHeight] the others leave it ([MeetRadarLayout.fittedDiameter]):
 * the others are measured first, so the radar never moves them.
 */
@Composable
private fun RadarFit(
    viewportHeight: Dp,
    modifier: Modifier,
    top: @Composable () -> Unit,
    radar: @Composable () -> Unit,
    bottom: @Composable () -> Unit,
) {
    Layout(contents = listOf(top, radar, bottom), modifier = modifier.fillMaxWidth()) { (tops, radars, bottoms), constraints ->
        val width = constraints.maxWidth
        val loose = Constraints(maxWidth = width)
        val above = tops.map { it.measure(loose) }
        val under = bottoms.map { it.measure(loose) }
        val padding = RADAR_PADDING * 2
        val others = (above + under).sumOf { it.height }.toDp() + padding
        val diameter = MeetRadarLayout.fittedDiameter(viewportHeight, others, width.toDp() - RADAR_GUTTER * 2)
        val rings = radars.map { it.measure(Constraints.fixed(width, (diameter + padding).roundToPx())) }
        val placed = above + rings + under
        layout(width, placed.sumOf { it.height }) {
            var y = 0
            placed.forEach {
                it.placeRelative(0, y)
                y += it.height
            }
        }
    }
}

/** Past this many devices, the radar gives way to a list. */
private const val RADAR_CAPACITY = 6

/** At this font scale and above, the radar gives way to a list. */
private const val LIST_FONT_SCALE = 1.5f

/** How long an ending has to last before it shows: leaving the codes passes through a brief one. */
private const val ENDING_SETTLE_MS = 400L

/** How long an ending's notice shows. */
private const val ENDING_SHOWN_MS = 3_000L

/** How long the live status keeps an announcement. */
private const val SPOKEN_MS = 4_000L

/** Between announcements of devices that started asking together. */
private const val ANNOUNCE_GAP_MS = 1_500L

/** The least room beside the radar, each side. */
private val RADAR_GUTTER = 16.dp
