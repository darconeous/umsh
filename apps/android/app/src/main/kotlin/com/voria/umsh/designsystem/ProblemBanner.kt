package com.voria.umsh.designsystem

import android.icu.text.NumberFormat
import androidx.annotation.DrawableRes
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.Layout
import androidx.compose.ui.unit.Constraints
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.voria.umsh.R
import com.voria.umsh.app.Tags
import com.voria.umsh.services.radio.RadioBanner
import com.voria.umsh.services.radio.RadioBanner.RejectReason
import com.voria.umsh.services.radio.UlcpStatusText
import java.time.Instant

/**
 * The app-level problem slot (`radio-control.svg` boards 2–5): an icon, the
 * problem, a detail line, and at most one action. Attention states take the
 * warning container, failures the error container; wording, not tint,
 * tells them apart. It pushes content down and never floats. Where rows
 * reflow ([rowReflows], `large-text.svg` AQ-7) it shows the title and the
 * action only: the action opens the page that holds the detail.
 */
@Composable
fun ProblemBanner(
    @DrawableRes icon: Int,
    title: String,
    detail: String?,
    tone: RadioBanner.Tone,
    modifier: Modifier = Modifier,
    action: Pair<String, () -> Unit>? = null,
) {
    val (container, content) = when (tone) {
        RadioBanner.Tone.Warning -> UmshColors.warning.container to UmshColors.warning.onContainer
        RadioBanner.Tone.Error -> MaterialTheme.colorScheme.errorContainer to MaterialTheme.colorScheme.onErrorContainer
    }
    BoxWithConstraints {
        val short = rowReflows(maxWidth, LocalDensity.current.fontScale)
        ProblemBanner(
            leading = { Icon(painterResource(icon), contentDescription = null, modifier = Modifier.size(24.dp)) },
            title = title,
            detail = detail.takeUnless { short },
            container = container,
            content = content,
            modifier = modifier,
            trailing = action?.let { (label, onClick) ->
                {
                    TextButton(
                        onClick = onClick,
                        colors = ButtonDefaults.textButtonColors(contentColor = LocalContentColor.current),
                        modifier = Modifier.testTag(Tags.BANNER_ACTION),
                    ) { Text(label) }
                }
            },
        )
    }
}

/**
 * The same slot in [container] colors, with its own [leading] and
 * [trailing] content (a spinner and Cancel, a close button) and height:
 * the management status strip.
 */
@Composable
fun ProblemBanner(
    leading: @Composable () -> Unit,
    title: String,
    detail: String?,
    container: Color,
    content: Color,
    modifier: Modifier = Modifier,
    minHeight: Dp = 72.dp,
    trailing: (@Composable () -> Unit)? = null,
) {
    Surface(color = container, contentColor = content, modifier = modifier.fillMaxWidth()) {
        BannerLayout(
            leading = leading,
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    // Only the title is a live region: it changes when the problem
                    // does. The detail carries an age that ticks each minute, and
                    // a live region around it would be read out again each time.
                    Text(
                        title,
                        style = MaterialTheme.typography.titleSmall,
                        modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
                    )
                    detail?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
                }
            },
            trailing = trailing,
            modifier = Modifier
                .heightIn(min = minHeight)
                .padding(start = 16.dp, end = 8.dp, top = 8.dp, bottom = 8.dp),
        )
    }
}

/**
 * The banner's row: [leading], the text, and [trailing] beside it, all
 * centered on one line. When [trailing] would leave the text less than
 * half the room beside the leading content (long words, large text), it
 * moves under the text instead, at the end, so the text keeps its width.
 */
@Composable
private fun BannerLayout(
    leading: @Composable () -> Unit,
    text: @Composable () -> Unit,
    trailing: (@Composable () -> Unit)?,
    modifier: Modifier = Modifier,
) {
    Layout(contents = listOf(leading, text, trailing ?: {}), modifier = modifier) { (leads, texts, trails), constraints ->
        val gap = BANNER_GAP.roundToPx()
        val loose = constraints.copy(minWidth = 0, minHeight = 0)
        val lead = leads.map { it.measure(loose) }
        val leadWidth = lead.maxOfOrNull { it.width } ?: 0
        val width = constraints.maxWidth
        // The room for text and trailing content together, past the leading content and its gap.
        val room = (width - (if (leadWidth > 0) leadWidth + gap else 0)).coerceAtLeast(0)
        val trailWidth = trails.maxOfOrNull { it.maxIntrinsicWidth(Constraints.Infinity) } ?: 0
        val besideText = room - (if (trailWidth > 0) trailWidth + gap else 0)
        val stacked = trailWidth > 0 && constraints.hasBoundedWidth && besideText < room / 2
        val textWidth = if (stacked) room else besideText.coerceAtLeast(0)
        val body = texts.map { it.measure(Constraints(maxWidth = textWidth)) }
        val trail = trails.map { it.measure(Constraints(maxWidth = if (stacked) room else trailWidth)) }
        val leadHeight = lead.maxOfOrNull { it.height } ?: 0
        val bodyHeight = body.maxOfOrNull { it.height } ?: 0
        val trailHeight = trail.maxOfOrNull { it.height } ?: 0
        // The leading content and the text share a line, centered on each other; stacked, the action goes under it.
        val line = maxOf(leadHeight, bodyHeight)
        val content = if (stacked) line + trailHeight else maxOf(line, trailHeight)
        val height = content.coerceIn(constraints.minHeight, constraints.maxHeight)
        val top = (height - content) / 2
        layout(width, height) {
            if (stacked) {
                lead.forEach { it.placeRelative(0, top + (line - it.height) / 2) }
                val textStart = width - room
                body.forEach { it.placeRelative(textStart, top + (line - it.height) / 2) }
                trail.forEach { it.placeRelative(width - it.width, top + line) }
            } else {
                lead.forEach { it.placeRelative(0, (height - it.height) / 2) }
                val textStart = width - room
                body.forEach { it.placeRelative(textStart, (height - it.height) / 2) }
                trail.forEach { it.placeRelative(width - it.width, (height - it.height) / 2) }
            }
        }
    }
}

private val BANNER_GAP = 16.dp

/** What a radio banner's one action does. */
enum class RadioBannerAction {
    /** Opens Choose a radio. */
    ChooseRadio,

    /** Opens Radio Detail. */
    Details,

    /** Android's own Bluetooth request. */
    TurnOn,

    /** Asks for Nearby devices, or opens the app's settings once Android stops asking. */
    Allow,
}

/** The action a radio banner offers; null for none. */
fun RadioBanner.action(): RadioBannerAction? = when (this) {
    RadioBanner.NoRadio -> RadioBannerAction.ChooseRadio
    is RadioBanner.Disconnected, is RadioBanner.Failed, is RadioBanner.TransmissionRejected -> RadioBannerAction.Details
    is RadioBanner.BluetoothOff -> RadioBannerAction.TurnOn
    RadioBanner.NearbyDenied -> RadioBannerAction.Allow
}

/** The radio's banner, with its action when [onAction] is given. */
@Composable
fun RadioProblemBanner(
    banner: RadioBanner,
    now: Instant,
    modifier: Modifier = Modifier,
    onAction: ((RadioBannerAction) -> Unit)? = null,
) {
    val (icon, title) = when (banner) {
        RadioBanner.NoRadio -> R.drawable.ic_bluetooth to R.string.banner_no_radio_title
        is RadioBanner.Disconnected -> R.drawable.ic_sensors_off to R.string.banner_disconnected_title
        is RadioBanner.BluetoothOff -> R.drawable.ic_bluetooth_disabled to R.string.banner_bluetooth_off_title
        RadioBanner.NearbyDenied -> R.drawable.ic_bluetooth to R.string.banner_nearby_denied_title
        is RadioBanner.Failed -> R.drawable.ic_error to R.string.banner_failed_title
        is RadioBanner.TransmissionRejected -> R.drawable.ic_warning to R.string.banner_tx_rejected_title
    }
    val detail = when (banner) {
        RadioBanner.NoRadio -> stringResource(R.string.banner_detail_choose_radio)
        RadioBanner.NearbyDenied -> stringResource(R.string.banner_detail_needs_permission)
        is RadioBanner.Disconnected -> lastReading(banner.reading, now)
        is RadioBanner.BluetoothOff -> lastReading(banner.reading, now)
        is RadioBanner.Failed -> lastReading(banner.reading, now)
        is RadioBanner.TransmissionRejected -> {
            val reason = rejectReason(banner.reason)
            val name = banner.reading.name
            val percent = banner.reading.percent
            when {
                name != null && percent != null ->
                    stringResource(R.string.banner_detail_reason_battery, reason, name, percentText(percent))
                name != null -> stringResource(R.string.banner_detail_reason_radio, reason, name)
                else -> reason
            }
        }
    }
    ProblemBanner(
        icon = icon,
        title = stringResource(title),
        detail = detail,
        tone = banner.tone,
        modifier = modifier.testTag(Tags.RADIO_BANNER),
        action = onAction?.let { handle ->
            banner.action()?.let { action ->
                val label = when (action) {
                    RadioBannerAction.ChooseRadio -> R.string.banner_action_choose_radio
                    RadioBannerAction.Details -> R.string.banner_action_details
                    RadioBannerAction.TurnOn -> R.string.banner_action_turn_on
                    RadioBannerAction.Allow -> R.string.banner_action_allow
                }
                stringResource(label) to { handle(action) }
            }
        },
    )
}

/** Stored data did not read; stacked above any radio banner. */
@Composable
fun DataLoadBanner(onRetry: () -> Unit, modifier: Modifier = Modifier) {
    ProblemBanner(
        icon = R.drawable.ic_error,
        title = stringResource(R.string.banner_data_load_title),
        detail = stringResource(R.string.banner_detail_data_load),
        tone = RadioBanner.Tone.Error,
        action = stringResource(R.string.banner_retry) to onRetry,
        modifier = modifier.testTag(Tags.DATA_LOAD_BANNER),
    )
}

/** "T1000-E · Last battery 78%, 12 min. ago", or as much of it as is known. */
@Composable
private fun lastReading(reading: RadioBanner.Reading, now: Instant): String? {
    val name = reading.name ?: return null
    val percent = reading.percent
    val readAt = reading.readAtMs
    if (percent == null || readAt == null) return name
    return stringResource(
        R.string.banner_detail_last_battery,
        name,
        percentText(percent),
        ageText(Instant.ofEpochMilli(readAt), now),
    )
}

@Composable
private fun percentText(percent: Int): String =
    NumberFormat.getPercentInstance(LocalConfiguration.current.locales[0]).format(percent / 100.0)

@Composable
private fun rejectReason(reason: RejectReason): String = when (reason) {
    RejectReason.DutyCycle -> stringResource(R.string.banner_reason_duty_cycle)
    RejectReason.ChannelBusy -> stringResource(R.string.banner_reason_channel_busy)
    RejectReason.RadioBusy -> stringResource(R.string.banner_reason_radio_busy)
    RejectReason.QueueFull -> stringResource(R.string.banner_reason_queue_full)
    is RejectReason.Status -> stringResource(UlcpStatusText.text(reason.code), reason.code.toLong())
}
