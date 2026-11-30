package com.voria.umsh.features.remotemanagement

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.voria.umsh.R
import com.voria.umsh.app.Tags
import com.voria.umsh.designsystem.ConfirmDialog
import com.voria.umsh.designsystem.DetailPane
import com.voria.umsh.designsystem.LeaveGuard
import com.voria.umsh.designsystem.StatusStrip
import com.voria.umsh.designsystem.StripState
import com.voria.umsh.designsystem.UmshAlertDialog
import com.voria.umsh.designsystem.UmshScaffold
import com.voria.umsh.designsystem.UmshTopAppBar
import com.voria.umsh.designsystem.ageText
import com.voria.umsh.designsystem.reasonText
import com.voria.umsh.designsystem.topBarHeading
import com.voria.umsh.services.mobilecore.CoreErrors
import java.time.Instant

/** A warning to confirm before Apply, in the category's own words (iOS `applyWarning`). */
data class ApplyWarning(val title: String, val message: String)

/**
 * What a page with settings adds to the chrome (iOS `RemoteCategoryChrome`):
 * Apply in place of Refresh once there are edits, and a question before
 * leaving with edits or a value that cannot be applied, either of which
 * the operator typed.
 */
class Editing(
    val hasEdits: Boolean,
    val hasProblems: Boolean,
    /** Asked on every route into Apply, Apply and go back included. */
    val warning: ApplyWarning?,
    /** Write the edits; with `leaveAfter`, [leaving] is set once the device answered as asked. */
    val apply: (leaveAfter: Boolean) -> Unit,
    /** The edits thrown away on leaving. */
    val discard: () -> Unit,
    /**
     * An Apply and go back went through: the page leaves, then [left]
     * clears it. Held by the page's ViewModel, so a configuration change
     * during the apply still leaves once it lands.
     */
    val leaving: Boolean,
    val left: () -> Unit,
)

/**
 * Every management page's chrome (`manage-device.svg` 1–6, §3.6): the top
 * bar with the category as its title and the device's name under it
 * (several can be open in different stacks), Refresh, or Apply once there
 * are edits, and the status strip under the bar. [onRefresh] null hides
 * Refresh (after firmware update entry). With [editing], Back with edits
 * asks first (board 4), and so opts the page out of predictive back.
 */
@Composable
fun ManagementScaffold(
    title: String,
    subtitle: String?,
    onBack: (() -> Unit)?,
    view: ManagedView?,
    onRefresh: (() -> Unit)?,
    onCancel: () -> Unit,
    onDismissProblem: () -> Unit,
    tag: String,
    editing: Editing? = null,
    content: @Composable (PaddingValues) -> Unit,
) {
    val busy = view?.busy == true
    var askingToLeave by rememberSaveable { mutableStateOf(false) }
    var confirmingApply by rememberSaveable { mutableStateOf(false) }
    var leavesAfterApply by rememberSaveable { mutableStateOf(false) }
    val asksBeforeLeaving = editing != null && (editing.hasEdits || editing.hasProblems)

    val runApply: () -> Unit = {
        confirmingApply = false
        editing?.apply?.invoke(leavesAfterApply)
    }
    if (editing?.leaving == true) {
        LaunchedEffect(Unit) {
            editing.left()
            onBack?.invoke()
        }
    }
    val beginApply: (Boolean) -> Unit = { leaving ->
        leavesAfterApply = leaving
        if (editing?.warning != null) confirmingApply = true else runApply()
    }
    val back: (() -> Unit)? = onBack?.let { leave -> { if (asksBeforeLeaving) askingToLeave = true else leave() } }
    BackHandler(enabled = asksBeforeLeaving && onBack != null) { askingToLeave = true }
    // A rail selection beside the page asks the same (`large-screen-pages.svg` 4); the
    // answer goes back to it, which closes the page itself.
    var railAnswer by remember { mutableStateOf<((Boolean) -> Unit)?>(null) }
    LeaveGuard(asksBeforeLeaving && onBack != null) { answer ->
        railAnswer = answer
        askingToLeave = true
    }
    val answerRail: (Boolean) -> Boolean = { leave ->
        val answer = railAnswer
        railAnswer = null
        answer?.invoke(leave)
        answer != null
    }

    // Beside a list, the card every detail page has (D21, `manage-device.svg` 10); alone, none.
    DetailPane {
        UmshScaffold(
            topBar = {
                Column {
                    UmshTopAppBar(
                        title = {
                            Column {
                                Text(title, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.topBarHeading().testTag(Tags.MANAGE_TITLE))
                                subtitle?.let {
                                    Text(
                                        it,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                        modifier = Modifier.testTag(Tags.MANAGE_SUBTITLE),
                                    )
                                }
                            }
                        },
                        onBack = back,
                        actions = {
                            if (editing?.hasEdits == true) {
                                TextButton(
                                    onClick = { beginApply(false) },
                                    enabled = !busy,
                                    modifier = Modifier.testTag(Tags.MANAGE_APPLY),
                                ) { Text(stringResource(R.string.manage_apply), fontWeight = FontWeight.SemiBold) }
                            } else if (onRefresh != null) {
                                IconButton(onClick = onRefresh, enabled = !busy, modifier = Modifier.testTag(Tags.MANAGE_REFRESH)) {
                                    Icon(painterResource(R.drawable.ic_refresh), contentDescription = stringResource(R.string.manage_refresh))
                                }
                            }
                        },
                    )
                    val strip = when {
                        view == null -> null
                        busy -> StripState.Waiting
                        else -> view.problem?.let { StripState.Problem(reasonText(ManagementText.problem(it))) }
                    }
                    StatusStrip(strip, onCancel = onCancel, onDismiss = onDismissProblem)
                }
            },
            modifier = Modifier.testTag(tag),
            content = content,
        )
    }

    if (askingToLeave && editing != null) {
        LeaveWithEditsDialog(
            offersApply = editing.hasEdits,
            onApplyAndGoBack = {
                askingToLeave = false
                // The page leaves once the device has the edits; the rail's destination waits for another tap.
                answerRail(false)
                beginApply(true)
            },
            onDiscard = {
                askingToLeave = false
                editing.discard()
                if (!answerRail(true)) onBack?.invoke()
            },
            onKeepEditing = {
                askingToLeave = false
                answerRail(false)
            },
        )
    }
    val warning = editing?.warning
    if (confirmingApply && warning != null) {
        ConfirmDialog(
            title = warning.title,
            body = warning.message,
            confirm = warning.title,
            onConfirm = runApply,
            onDismiss = { confirmingApply = false },
        )
    }
}

/** "You have unapplied changes." (`manage-device.svg` 4), in iOS's words. */
@Composable
private fun LeaveWithEditsDialog(offersApply: Boolean, onApplyAndGoBack: () -> Unit, onDiscard: () -> Unit, onKeepEditing: () -> Unit) {
    UmshAlertDialog(
        onDismissRequest = onKeepEditing,
        modifier = Modifier.testTag(Tags.MANAGE_LEAVE_DIALOG),
        title = stringResource(R.string.manage_leave_title),
        confirmButton = {
            Column(horizontalAlignment = Alignment.End, verticalArrangement = Arrangement.spacedBy(0.dp)) {
                if (offersApply) {
                    TextButton(onClick = onApplyAndGoBack, modifier = Modifier.testTag(Tags.MANAGE_LEAVE_APPLY)) {
                        Text(stringResource(R.string.manage_leave_apply))
                    }
                }
                TextButton(
                    onClick = onDiscard,
                    colors = ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.error),
                    modifier = Modifier.testTag(Tags.MANAGE_LEAVE_DISCARD),
                ) { Text(stringResource(R.string.manage_leave_discard)) }
                TextButton(onClick = onKeepEditing, modifier = Modifier.testTag(Tags.MANAGE_LEAVE_KEEP)) {
                    Text(stringResource(R.string.manage_leave_keep))
                }
            }
        },
    )
}

/**
 * How fresh a page's values are (§3.6, iOS `RemoteReadingFooter`): one
 * line per page, in the first reading section's footer. Values prefilled
 * from the cache are the device as it was last seen, never shown as now.
 */
@Composable
fun FreshnessLine(reading: CategoryReading?, busy: Boolean, now: Instant, modifier: Modifier = Modifier) {
    val asOf = reading?.asOfMs
    val text = when {
        busy -> stringResource(R.string.manage_asking)
        asOf == null -> stringResource(R.string.manage_not_read_yet)
        reading.isFresh -> stringResource(R.string.manage_read_just_now)
        else -> stringResource(R.string.manage_last_read, ageText(Instant.ofEpochMilli(asOf), now))
    }
    Text(
        text,
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp).testTag(Tags.MANAGE_FRESHNESS),
    )
}

/**
 * A management page before its device is open: a spinner, or "Can't
 * manage this device" with the error's sentence (§3.12).
 */
@Composable
fun ManagementOpening(state: ManagedPageViewModel.Opening, title: String, onBack: (() -> Unit)?, tag: String) {
    UmshScaffold(
        topBar = { UmshTopAppBar(title, onBack = onBack) },
        modifier = Modifier.testTag(tag),
    ) { padding ->
        Box(Modifier.padding(padding).fillMaxSize(), contentAlignment = Alignment.Center) {
            when (state) {
                is ManagedPageViewModel.Opening.Failed -> Column(
                    Modifier.padding(24.dp).testTag(Tags.MANAGE_FAILED),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Icon(
                        painterResource(R.drawable.ic_error),
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.outline,
                        modifier = Modifier.size(40.dp),
                    )
                    Text(stringResource(R.string.manage_cant_manage), style = MaterialTheme.typography.titleMedium)
                    Text(
                        reasonText(CoreErrors.reason(state.error)),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                else -> CircularProgressIndicator()
            }
        }
    }
}
