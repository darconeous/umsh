package com.voria.umsh.features.peers

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.voria.umsh.R
import com.voria.umsh.app.LocalAppRuntime
import com.voria.umsh.app.Tags
import com.voria.umsh.core.MobilePfsOutcome
import com.voria.umsh.core.MobilePfsPhase
import com.voria.umsh.designsystem.ActionRow
import com.voria.umsh.designsystem.DetailPane
import com.voria.umsh.designsystem.FailureDialog
import com.voria.umsh.designsystem.MeasurePresentation
import com.voria.umsh.designsystem.UmshScaffold
import com.voria.umsh.designsystem.UmshTopAppBar
import com.voria.umsh.designsystem.ValueRow
import com.voria.umsh.designsystem.rememberDisplayNames
import kotlin.coroutines.cancellation.CancellationException
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.launch

/**
 * A saved peer's PFS session as this phone knows it: where it stands, how
 * long it has left and who asked for it, how the last one ended, any
 * retired session kept, and the one thing to do about it. Pushed on the
 * stack of the page that opened it (D12).
 */
@Composable
fun PfsSessionScreen(address: String, onBack: () -> Unit) {
    val runtime = LocalAppRuntime.current
    val state by runtime.appState.collectAsStateWithLifecycle()
    val sessions by runtime.pfsSessions.collectAsStateWithLifecycle()
    val radio by runtime.radio.collectAsStateWithLifecycle()
    val now by runtime.now.collectAsStateWithLifecycle()
    val names = rememberDisplayNames()
    val locale = LocalConfiguration.current.locales[0]
    val scope = rememberCoroutineScope()
    var acting by remember { mutableStateOf(false) }
    var failure by remember { mutableStateOf<Throwable?>(null) }
    val peer = state?.peers?.firstOrNull { it.address == address }
    val session = sessions[address]
    val phase = session?.phase ?: MobilePfsPhase.NONE
    val name = peer?.let { names.peer(it) } ?: ""

    fun act(command: (String) -> Deferred<Unit>) {
        if (acting) return
        acting = true
        scope.launch {
            try {
                command(address).await()
            } catch (error: CancellationException) {
                throw error
            } catch (error: Exception) {
                failure = error
            } finally {
                acting = false
            }
        }
    }

    DetailPane {
        UmshScaffold(
            topBar = { UmshTopAppBar(title = stringResource(R.string.pfs_session), subtitle = name.ifEmpty { null }, onBack = onBack) },
            modifier = Modifier.testTag(Tags.PFS_PAGE),
        ) { padding ->
            Box(Modifier.padding(padding).fillMaxWidth(), contentAlignment = Alignment.TopCenter) {
                LazyColumn(Modifier.widthIn(max = 600.dp).fillMaxWidth()) {
                    item(key = "status") {
                        ValueRow(stringResource(R.string.pfs_status), statusText(phase), tag = Tags.PFS_STATUS)
                    }
                    if (phase == MobilePfsPhase.ACTIVE) {
                        session?.endsAtMs?.let { endsAt ->
                            item(key = "ends") {
                                ValueRow(
                                    stringResource(R.string.pfs_ends_in),
                                    MeasurePresentation.timeLeft(endsAt.toLong() - now.toEpochMilli(), locale),
                                )
                            }
                        }
                        item(key = "by") {
                            val by = if (session?.startedHere == true) stringResource(R.string.pfs_you) else name
                            ValueRow(stringResource(R.string.pfs_started_by), by)
                        }
                    } else {
                        session?.last?.let { last ->
                            item(key = "last") {
                                val label = if (isAttempt(last)) R.string.pfs_last_attempt else R.string.pfs_last_session
                                ValueRow(stringResource(label), outcomeText(last, name), tag = Tags.PFS_LAST)
                            }
                        }
                    }
                    val retiredEnds = session?.retiredEndsAtMs
                    if (phase == MobilePfsPhase.NONE && retiredEnds != null) {
                        item(key = "retired") {
                            val value = if (session.retiredClosing) {
                                stringResource(R.string.pfs_closing)
                            } else {
                                MeasurePresentation.timeLeft(retiredEnds.toLong() - now.toEpochMilli(), locale)
                            }
                            ValueRow(stringResource(R.string.pfs_retired), value, tag = Tags.PFS_RETIRED)
                        }
                    }
                    item(key = "action") {
                        val enabled = !acting && radio?.carriesThisPhone == true
                        when {
                            phase == MobilePfsPhase.NONE ->
                                ActionRow(stringResource(R.string.pfs_start), MaterialTheme.colorScheme.primary, Tags.PFS_START, enabled) {
                                    act(runtime::startPfs)
                                }
                            phase == MobilePfsPhase.STARTING && session?.startedHere == true ->
                                ActionRow(stringResource(R.string.pfs_cancel), MaterialTheme.colorScheme.error, Tags.PFS_CANCEL, enabled) {
                                    act(runtime::endPfs)
                                }
                            else ->
                                ActionRow(stringResource(R.string.pfs_end), MaterialTheme.colorScheme.error, Tags.PFS_END, enabled) {
                                    act(runtime::endPfs)
                                }
                        }
                    }
                }
            }
        }
    }
    failure?.let { error ->
        FailureDialog(
            stringResource(R.string.peer_not_changed_title),
            stringResource(R.string.peer_failure_body),
            error,
        ) { failure = null }
    }
}

/** How a session's [phase] reads, here and on the peer page. */
@Composable
fun statusText(phase: MobilePfsPhase): String = stringResource(
    when (phase) {
        MobilePfsPhase.NONE -> R.string.pfs_none
        MobilePfsPhase.STARTING -> R.string.pfs_starting
        MobilePfsPhase.ACTIVE -> R.string.pfs_active
    },
)

/** Whether [outcome] says how a request failed, not how a session ended. */
private fun isAttempt(outcome: MobilePfsOutcome): Boolean = when (outcome) {
    MobilePfsOutcome.NO_RESPONSE, MobilePfsOutcome.TOO_MANY, MobilePfsOutcome.NOT_SENT, MobilePfsOutcome.FAILED -> true
    MobilePfsOutcome.EXPIRED, MobilePfsOutcome.ENDED_HERE, MobilePfsOutcome.ENDED_BY_PEER -> false
}

@Composable
private fun outcomeText(outcome: MobilePfsOutcome, peer: String): String = when (outcome) {
    MobilePfsOutcome.EXPIRED -> stringResource(R.string.pfs_expired)
    MobilePfsOutcome.ENDED_HERE -> stringResource(R.string.pfs_ended_by_you)
    MobilePfsOutcome.ENDED_BY_PEER -> stringResource(R.string.pfs_ended_by, peer)
    MobilePfsOutcome.NO_RESPONSE -> stringResource(R.string.pfs_no_response)
    MobilePfsOutcome.TOO_MANY -> stringResource(R.string.pfs_too_many)
    MobilePfsOutcome.NOT_SENT -> stringResource(R.string.pfs_not_sent)
    MobilePfsOutcome.FAILED -> stringResource(R.string.pfs_failed)
}
