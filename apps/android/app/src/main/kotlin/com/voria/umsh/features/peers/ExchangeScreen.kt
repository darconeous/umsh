package com.voria.umsh.features.peers

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.OutlinedButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.voria.umsh.R
import com.voria.umsh.app.Tags
import com.voria.umsh.designsystem.DetailPane
import com.voria.umsh.designsystem.PairedButtons
import com.voria.umsh.designsystem.UmshColors
import com.voria.umsh.designsystem.UmshScaffold
import com.voria.umsh.designsystem.UmshTopAppBar
import com.voria.umsh.designsystem.identifierAnnotated
import com.voria.umsh.designsystem.userIsolated
import com.voria.umsh.models.MeetDevice
import com.voria.umsh.models.MeetExchange
import kotlin.math.roundToInt

/**
 * The code page of a contact exchange (`nearby-exchange.svg` 3–4): the
 * code both holders compare with Same and Different, then, once Same is
 * pressed, waiting for the other device. Its title is the other device's
 * glyph and model. Back leaves the attempt for both, under a fresh key
 * ([com.voria.umsh.app.ShellViewModel]). Asking, being asked and an
 * ending all stay on Add peer's radar; the shell pushes and closes this
 * page as the comparison starts and ends ([com.voria.umsh.app.ShellState.followMeet]).
 */
@Composable
fun ExchangeScreen(onBack: () -> Unit) {
    val exchange = checkNotNull(LocalExchangeHost.current) { "the exchange outside the shell" }
    val meet by exchange.meet.collectAsStateWithLifecycle()
    val state = meet?.exchange
    val device = meet?.device
    DetailPane {
        UmshScaffold(
            topBar = {
                if (device != null) {
                    // The model, after its glyph: the glyph is its color for this visit, said by nothing.
                    UmshTopAppBar(
                        meetModelName(device.model),
                        onBack = onBack,
                        titleTag = Tags.EXCHANGE_TITLE,
                        titleLeading = { MeetGlyph(device.colorRgb, device.model, diameter = 32.dp) },
                    )
                } else {
                    UmshTopAppBar(title = {}, onBack = onBack)
                }
            },
            modifier = Modifier.testTag(Tags.EXCHANGE),
        ) { padding ->
            // At most 600 dp wide, centered, as every page beside the rail (G6).
            Box(Modifier.fillMaxSize().padding(padding), contentAlignment = Alignment.TopCenter) {
                Column(
                    Modifier
                        .widthIn(max = 600.dp)
                        .fillMaxSize()
                        .padding(horizontal = 24.dp, vertical = 24.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    if (state is MeetExchange.Comparing) {
                        Comparing(state, onSame = { exchange.confirm(true) }, onDifferent = { exchange.confirm(false) })
                    }
                    // Anything else is passing: the page closes, or gives way to the new peer's.
                }
            }
        }
    }
}

/**
 * The other device not yet confirmed: a spinner over the line saying whom
 * the page waits for (board 4). The line is the one stop, announced
 * as it appears; the spinner beside it says nothing more.
 */
@Composable
private fun Waiting(device: MeetDevice) {
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        CircularProgressIndicator(
            Modifier.size(24.dp).testTag(Tags.EXCHANGE_WAITING_SPINNER).clearAndSetSemantics {},
            trackColor = MaterialTheme.colorScheme.secondaryContainer,
            strokeWidth = 3.dp,
        )
        Text(
            stringResource(R.string.exchange_waiting, userIsolated(meetModelName(device.model))),
            style = MaterialTheme.typography.bodyLarge,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            textAlign = TextAlign.Center,
            modifier = Modifier.padding(top = 16.dp).semantics { liveRegion = LiveRegionMode.Polite }.testTag(Tags.EXCHANGE_WAITING),
        )
    }
}

/**
 * The code (boards 3–4). Same sends this phone's identity; nothing
 * identifying goes out before it. Once pressed, a check confirms this side
 * and the page waits for the other. The answers sit at the bottom, in
 * reach of the thumb, and the code scrolls above them when it needs the
 * room (`large-text.svg` AQ-8).
 */
@Composable
private fun androidx.compose.foundation.layout.ColumnScope.Comparing(
    state: MeetExchange.Comparing,
    onSame: () -> Unit,
    onDifferent: () -> Unit,
) {
    if (state.sent) {
        Spacer(Modifier.weight(1f))
        Code(state)
        Icon(
            painterResource(R.drawable.ic_check_circle),
            contentDescription = stringResource(R.string.exchange_same_pressed),
            tint = UmshColors.fixed.connected,
            modifier = Modifier.padding(top = 24.dp).size(48.dp).testTag(Tags.EXCHANGE_SAME_PRESSED),
        )
        Spacer(Modifier.weight(0.6f))
        Waiting(state.device)
        Spacer(Modifier.weight(1f))
        return
    }
    AboveAnswers(
        content = {
            Code(state)
            Text(
                stringResource(R.string.exchange_compare),
                style = MaterialTheme.typography.bodyLarge,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Center,
                // Announced as Comparing starts: the other person is waiting for an answer.
                modifier = Modifier.padding(top = 16.dp).semantics { liveRegion = LiveRegionMode.Polite }.testTag(Tags.EXCHANGE_COMPARE),
            )
        },
        answers = {
            Answers(
                secondary = stringResource(R.string.exchange_different),
                secondaryTag = Tags.EXCHANGE_DIFFERENT,
                onSecondary = onDifferent,
                primary = stringResource(R.string.exchange_same),
                primaryTag = Tags.EXCHANGE_SAME,
                onPrimary = onSame,
            )
        },
    )
}

@Composable
private fun Code(state: MeetExchange.Comparing) {
    Text(
        // ASCII digits, isolated, read one by one; never a resource.
        identifierAnnotated(ExchangeCode.grouped(state.code), monospace = true),
        style = MaterialTheme.typography.displayMedium.copy(fontFamily = FontFamily.Monospace, fontWeight = FontWeight.SemiBold, letterSpacing = 2.sp),
        color = if (state.sent) MaterialTheme.colorScheme.onSurfaceVariant else MaterialTheme.colorScheme.onSurface,
        modifier = Modifier.testTag(Tags.EXCHANGE_CODE),
    )
}

/**
 * [content] a little above the middle of the room the [answers] leave,
 * and scrolling there when it needs more; the answers at the bottom.
 */
@Composable
private fun androidx.compose.foundation.layout.ColumnScope.AboveAnswers(
    content: @Composable androidx.compose.foundation.layout.ColumnScope.() -> Unit,
    answers: @Composable () -> Unit,
) {
    BoxWithConstraints(Modifier.weight(1f).fillMaxWidth()) {
        Column(
            Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).heightIn(min = maxHeight).padding(bottom = 16.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = AboveMiddle,
            content = content,
        )
    }
    answers()
}

/** Free room shared 1 : 1.4 above and below, as the drawn pages place the code. */
private object AboveMiddle : Arrangement.Vertical {
    override fun Density.arrange(totalSize: Int, sizes: IntArray, outPositions: IntArray) {
        var y = ((totalSize - sizes.sum()).coerceAtLeast(0) / 2.4f).roundToInt()
        sizes.forEachIndexed { index, size ->
            outPositions[index] = y
            y += size
        }
    }
}

/**
 * Two answers, each filling its half with the one that moves on last, or
 * stacked full width with it on top when a label would wrap (AQ-8).
 */
@Composable
private fun Answers(secondary: String, secondaryTag: String, onSecondary: () -> Unit, primary: String, primaryTag: String, onPrimary: () -> Unit) {
    PairedButtons(
        secondary = {
            OutlinedButton(onClick = onSecondary, modifier = Modifier.heightIn(min = 48.dp).testTag(secondaryTag)) { Text(secondary) }
        },
        primary = {
            Button(onClick = onPrimary, modifier = Modifier.heightIn(min = 48.dp).testTag(primaryTag)) { Text(primary) }
        },
    )
}
