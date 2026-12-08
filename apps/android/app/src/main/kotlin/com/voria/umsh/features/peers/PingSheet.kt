package com.voria.umsh.features.peers

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.withFrameMillis
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.hideFromAccessibility
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.voria.umsh.R
import com.voria.umsh.app.AppRuntime
import com.voria.umsh.app.Tags
import com.voria.umsh.designsystem.FailureDialog
import com.voria.umsh.designsystem.LocalCopyNotice
import com.voria.umsh.designsystem.MeasurePresentation
import com.voria.umsh.designsystem.NoticeHost
import com.voria.umsh.designsystem.SectionHeader
import com.voria.umsh.designsystem.UmshBottomSheet
import com.voria.umsh.designsystem.UmshColors
import com.voria.umsh.designsystem.ageText
import com.voria.umsh.designsystem.reasonText
import com.voria.umsh.models.DisplayNames
import com.voria.umsh.models.PeerSummary
import com.voria.umsh.models.PingOutcome
import com.voria.umsh.models.PingDirection
import com.voria.umsh.models.PingReply
import com.voria.umsh.models.Octets
import kotlinx.coroutines.Deferred
import java.time.Instant

/**
 * Ping (`ping-route.svg` 1–3): a bottom sheet over the peer page showing
 * the ping the page's Ping sent. The round trip and hops, Ping again, the
 * path the reply took with how each leg was heard, Reset route, and this
 * visit's earlier pings. A named repeater opens its page ([onOpenPeer],
 * which closes the sheet first); an unmatched hint offers the lookup.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun PingSheet(
    viewModel: PingViewModel,
    runtime: AppRuntime,
    peer: PeerSummary,
    names: DisplayNames,
    now: Instant,
    onOpenPeer: (PeerSummary) -> Unit,
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    UmshBottomSheet(
        onDismissRequest = viewModel::dismiss,
        sheetState = sheetState,
        modifier = Modifier.testTag(Tags.PING_SHEET),
    ) {
        // The sheet's window covers the shell's snackbar host: Reset route's notices are drawn in it.
        NoticeHost(Modifier.fillMaxWidth()) {
            val notice = LocalCopyNotice.current
            LaunchedEffect(viewModel) { viewModel.notices.collect { notice.show(it) } }
            PingContent(viewModel, runtime, peer, names, now) { opened ->
                viewModel.dismiss()
                onOpenPeer(opened)
            }
        }
    }
    val failure by viewModel.failure.collectAsStateWithLifecycle()
    failure?.let { error ->
        FailureDialog(
            stringResource(R.string.route_not_reset_title),
            stringResource(R.string.peer_failure_body),
            error,
            viewModel::dismissFailure,
        )
    }
}

@Composable
private fun PingContent(
    viewModel: PingViewModel,
    runtime: AppRuntime,
    peer: PeerSummary,
    names: DisplayNames,
    now: Instant,
    onOpenPeer: (PeerSummary) -> Unit,
) {
    val outstanding by viewModel.outstanding.collectAsStateWithLifecycle()
    val latest by viewModel.latest.collectAsStateWithLifecycle()
    val history by viewModel.history.collectAsStateWithLifecycle()
    val canPingAgain by viewModel.canPingAgain.collectAsStateWithLifecycle()
    val resetting by viewModel.resetting.collectAsStateWithLifecycle()
    val replyNames by viewModel.replyNames.collectAsStateWithLifecycle()
    PingSheetBody(
        PingSheetState(outstanding, latest, history, canPingAgain, resetting, replyNames),
        peer,
        names,
        now,
        onPingAgain = viewModel::pingAgain,
        onResetRoute = viewModel::resetRoute,
        onOpenPeer = onOpenPeer,
        lookUp = { hint, route -> runtime.lookUpRepeaterHint(hint, route) },
    )
}

/** What the sheet shows: the ping out, the latest that ended, this visit's, and the reply's names. */
internal data class PingSheetState(
    val outstanding: OutstandingPing?,
    val latest: PingRecord?,
    val history: List<PingRecord>,
    val canPingAgain: Boolean,
    val resetting: Boolean,
    val replyNames: NamedHops,
)

/** The sheet's content, drawn from [state] alone (`two-way-ping.svg`). */
@Composable
internal fun PingSheetBody(
    state: PingSheetState,
    peer: PeerSummary,
    names: DisplayNames,
    now: Instant,
    onPingAgain: () -> Unit,
    onResetRoute: () -> Unit,
    onOpenPeer: (PeerSummary) -> Unit,
    lookUp: ((Octets, List<Octets>) -> Deferred<Unit>)?,
    modifier: Modifier = Modifier,
) {
    val waiting = state.outstanding
    val latest = state.latest
    val reply = (latest?.outcome as? PingOutcome.Reply)?.reply?.takeIf { waiting == null }
    val layout = when {
        waiting != null -> TwoWayLayout.waiting()
        reply != null -> TwoWayLayout.of(reply.path).let { it.named(state.replyNames.forHints(it.hints.map { hint -> hint.octets })) }
        latest?.outcome == PingOutcome.TimedOut -> TwoWayLayout.timedOut()
        else -> TwoWayLayout.waiting()
    }
    // Everything before the result on show.
    val earlier = state.history.filter { waiting != null || it.id != latest?.id }

    Column(
        modifier
            .fillMaxWidth()
            .verticalScroll(rememberScrollState())
            .padding(bottom = 16.dp)
            .navigationBarsPadding(),
    ) {
        ResultRow(waiting, latest, Modifier.padding(horizontal = 24.dp))
        Button(
            onClick = onPingAgain,
            enabled = state.canPingAgain,
            modifier = Modifier.fillMaxWidth().padding(horizontal = 24.dp, vertical = 12.dp).testTag(Tags.PING_AGAIN),
        ) {
            Text(stringResource(R.string.ping_again))
        }
        SectionHeader(stringResource(R.string.ping_path))
        TwoWayPathRail(
            layout = layout,
            peer = peer,
            names = names,
            onOpen = onOpenPeer,
            lookUp = lookUp,
            modifier = Modifier.padding(horizontal = 16.dp).testTag(Tags.PING_PATH),
        )
        if (reply != null && layout.hasGuessedNames) {
            Text(
                stringResource(R.string.repeater_hint_footer),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(horizontal = 24.dp, vertical = 8.dp),
            )
        }
        TextButton(
            onClick = onResetRoute,
            enabled = !state.resetting,
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 4.dp).testTag(Tags.PING_RESET_ROUTE),
        ) {
            Text(stringResource(R.string.reset_route), color = MaterialTheme.colorScheme.error)
        }
        if (earlier.isNotEmpty()) {
            SectionHeader(stringResource(R.string.ping_earlier))
            earlier.forEach { EarlierRow(it, now) }
        }
    }
}

/**
 * The result: the round trip counting up beside a spinner while waiting;
 * then the round trip and hops, "No reply", or why it could not go. One
 * TalkBack node, a polite live region that reads the result once: while
 * waiting it says only that, so the ticking count is not announced.
 */
@Composable
private fun ResultRow(waiting: OutstandingPing?, latest: PingRecord?, modifier: Modifier = Modifier) {
    val locale = LocalConfiguration.current.locales[0]
    val caution = UmshColors.fixed.caution
    val waitingText = stringResource(R.string.waiting_for_reply)
    val outcome = latest?.outcome
    val reply = (outcome as? PingOutcome.Reply)?.reply
    val spoken = when {
        waiting != null -> waitingText
        reply != null -> replySpoken(reply)
        outcome == PingOutcome.TimedOut -> stringResource(R.string.ping_no_reply)
        outcome is PingOutcome.Unavailable -> reasonText(outcome.reason)
        else -> ""
    }
    Column(
        modifier
            .fillMaxWidth()
            .heightIn(min = 72.dp)
            .testTag(Tags.PING_RESULT)
            .semantics(mergeDescendants = true) {
                contentDescription = spoken
                liveRegion = LiveRegionMode.Polite
            },
        verticalArrangement = Arrangement.Center,
    ) {
        // What is drawn is read as [spoken], once: the ticking count is never read.
        Row(Modifier.semantics { hideFromAccessibility() }, verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(16.dp)) {
            when {
                waiting != null -> {
                    CircularProgressIndicator(Modifier.size(32.dp), strokeWidth = 3.dp)
                    var elapsed by remember(waiting.id) { mutableLongStateOf(0L) }
                    LaunchedEffect(waiting.id) {
                        while (true) {
                            withFrameMillis { elapsed = android.os.SystemClock.elapsedRealtime() - waiting.startedAtElapsedMs }
                            kotlinx.coroutines.delay(TICK_MS)
                        }
                    }
                    Text(
                        MeasurePresentation.seconds(elapsed, locale),
                        style = MaterialTheme.typography.displaySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.testTag(Tags.PING_ELAPSED),
                    )
                }
                reply != null -> {
                    ReplyMark(reply)
                    // At large text the round trip and the hop counts share the row, each wrapping in its half.
                    Box(Modifier.weight(1f)) {
                        reply.roundTripMs?.let {
                            Text(MeasurePresentation.seconds(it, locale), style = MaterialTheme.typography.displaySmall, fontWeight = FontWeight.Medium)
                        }
                    }
                    HopCounts(reply, Modifier.weight(1f))
                }
                outcome == PingOutcome.TimedOut -> {
                    Icon(painterResource(R.drawable.ic_error), contentDescription = null, tint = caution, modifier = Modifier.size(32.dp))
                    Text(stringResource(R.string.ping_no_reply), style = MaterialTheme.typography.headlineMedium, color = caution)
                }
                outcome is PingOutcome.Unavailable -> {
                    Icon(painterResource(R.drawable.ic_warning), contentDescription = null, tint = MaterialTheme.colorScheme.error, modifier = Modifier.size(32.dp))
                    Text(reasonText(outcome.reason), style = MaterialTheme.typography.titleMedium)
                }
            }
        }
        if (waiting == null && reply?.viaRouteRetry == true) {
            Text(
                stringResource(R.string.ping_answered_on_retry),
                style = MaterialTheme.typography.bodyMedium,
                color = caution,
                modifier = Modifier.padding(start = 48.dp).testTag(Tags.PING_RETRY_LINE).semantics { hideFromAccessibility() },
            )
        }
    }
}

/** A check for a reply; the retry mark, in amber, when only the retry was answered. */
@Composable
private fun ReplyMark(reply: PingReply) {
    if (reply.viaRouteRetry) {
        Icon(painterResource(R.drawable.ic_refresh), contentDescription = null, tint = UmshColors.fixed.caution, modifier = Modifier.size(32.dp))
    } else {
        Icon(painterResource(R.drawable.ic_check_circle), contentDescription = null, tint = UmshColors.fixed.connected, modifier = Modifier.size(32.dp))
    }
}

/** The way out's hop count, when the peer reported the way out and its length is known. */
private val PingReply.outHops: Int? get() = path.outHops?.takeIf { path.outReported }

/** The way back's hop count, when known. */
private val PingReply.backHops: Int? get() = path.backHops ?: hopCount

/** "▼ 3 hops" over "▲ 3 hops", the way out's left out when it is not known. */
@Composable
private fun HopCounts(reply: PingReply, modifier: Modifier = Modifier) {
    Column(modifier, horizontalAlignment = Alignment.End) {
        reply.outHops?.let { HopCount(PingDirection.Out, it, Tags.PING_HOPS_OUT) }
        reply.backHops?.let { HopCount(PingDirection.Back, it, Tags.PING_HOPS_BACK) }
    }
}

@Composable
private fun HopCount(direction: PingDirection, hops: Int, tag: String) {
    Row(Modifier.testTag(tag), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
        HopTriangle(direction, directionColor(direction), side = 12.dp)
        Text(
            pluralStringResource(R.plurals.route_hops, hops, hops),
            style = MaterialTheme.typography.titleSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.weight(1f, fill = false),
        )
    }
}

/** The way out in the theme's primary, the way back in its fixed teal, as the rails draw them. */
@Composable
private fun directionColor(direction: PingDirection): Color =
    if (direction == PingDirection.Out) MaterialTheme.colorScheme.primary else UmshColors.fixed.pingBack

/** "3 hops out, 3 hops back", or whichever way alone is known; null with neither. */
@Composable
private fun hopsSpoken(reply: PingReply): String? {
    // Always a counted phrase, "1 hop" included: the strings take nothing else.
    val out = reply.outHops?.let { pluralStringResource(R.plurals.route_hops, it, it) }
    val back = reply.backHops?.let { pluralStringResource(R.plurals.route_hops, it, it) }
    return when {
        out != null && back != null -> stringResource(R.string.ping_reply_spoken_both_legs, out, back)
        back != null -> stringResource(R.string.ping_reply_spoken_back_leg, back)
        out != null -> stringResource(R.string.ping_reply_spoken_out_leg, out)
        else -> null
    }
}

/** "Reply in 1.4 seconds, 3 hops out, 3 hops back", and the retry when it was only the retry. */
@Composable
private fun replySpoken(reply: PingReply): String {
    val locale = LocalConfiguration.current.locales[0]
    val time = reply.roundTripMs?.let { MeasurePresentation.secondsSpoken(it, locale) }
    val hops = hopsSpoken(reply)
    val base = when {
        time != null && hops != null -> stringResource(R.string.ping_reply_spoken, time, hops)
        time != null -> stringResource(R.string.ping_reply_spoken_time, time)
        hops != null -> stringResource(R.string.ping_reply_spoken_hops, hops)
        else -> stringResource(R.string.ping_reply_spoken_bare)
    }
    return if (reply.viaRouteRetry) stringResource(R.string.ping_spoken_with_retry, base, stringResource(R.string.ping_answered_on_retry)) else base
}

/** One earlier ping: "1.3 s ▼3 ▲3" or "No reply", and how long ago. */
@Composable
private fun EarlierRow(record: PingRecord, now: Instant) {
    val locale = LocalConfiguration.current.locales[0]
    val outcome = record.outcome
    if (outcome == PingOutcome.Canceled) return
    Row(
        Modifier
            .fillMaxWidth()
            .heightIn(min = 48.dp)
            .padding(horizontal = 24.dp)
            .semantics(mergeDescendants = true) {}
            .testTag(Tags.PING_EARLIER_ROW),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Row(Modifier.weight(1f), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            val style = MaterialTheme.typography.bodyLarge
            when (outcome) {
                is PingOutcome.Reply -> {
                    val reply = outcome.reply
                    val time = reply.roundTripMs?.let { MeasurePresentation.seconds(it, locale) }
                    val spoken = hopsSpoken(reply)
                    time?.let { Text(it, style = style) }
                    if (spoken != null) {
                        Row(
                            Modifier.clearAndSetSemantics { contentDescription = spoken },
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            reply.outHops?.let { EarlierCount(PingDirection.Out, it) }
                            reply.backHops?.let { EarlierCount(PingDirection.Back, it) }
                        }
                    } else if (time == null) {
                        Text(stringResource(R.string.ping_reply_spoken_bare), style = style)
                    }
                }
                PingOutcome.TimedOut -> Text(stringResource(R.string.ping_no_reply), style = style, color = UmshColors.fixed.caution)
                is PingOutcome.Unavailable -> Text(reasonText(outcome.reason), style = style, color = MaterialTheme.colorScheme.onSurfaceVariant)
                PingOutcome.Canceled -> Unit
            }
        }
        Spacer(Modifier.width(16.dp))
        Text(ageText(record.sentAt, maxOf(now, record.sentAt)), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

/** A small triangle and a bare count: "▼3". */
@Composable
private fun EarlierCount(direction: PingDirection, hops: Int) {
    val locale = LocalConfiguration.current.locales[0]
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(2.dp)) {
        HopTriangle(direction, directionColor(direction), side = 12.dp)
        Text(android.icu.text.NumberFormat.getIntegerInstance(locale).format(hops.toLong()), style = MaterialTheme.typography.bodyLarge)
    }
}

private const val TICK_MS = 100L
