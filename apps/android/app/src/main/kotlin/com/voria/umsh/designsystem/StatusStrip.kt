package com.voria.umsh.designsystem

import androidx.compose.foundation.layout.size
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.voria.umsh.R
import com.voria.umsh.app.Tags

/** What a management page's strip shows: a request outstanding, or what went wrong last. */
sealed interface StripState {
    /** "Waiting for the device…" with Cancel. */
    data object Waiting : StripState

    /** The problem's sentence, with a close button. */
    data class Problem(val text: String) : StripState
}

/**
 * The strip pinned under a management page's top bar (`manage-device.svg`
 * boards 2 and 6, iOS `ManagementStatusBar`): a spinner, "Waiting for the
 * device…" and Cancel while the device is asked something; else the
 * problem with a close button. Above the content rather than in it, so a
 * failure never sits below the fold. Its sentence is a polite live region.
 */
@Composable
fun StatusStrip(state: StripState?, onCancel: () -> Unit, onDismiss: () -> Unit, modifier: Modifier = Modifier) {
    when (state) {
        null -> Unit
        StripState.Waiting -> ProblemBanner(
            leading = {
                CircularProgressIndicator(Modifier.size(20.dp), strokeWidth = 2.dp, color = LocalContentColor.current)
            },
            title = stringResource(R.string.manage_waiting),
            detail = null,
            container = MaterialTheme.colorScheme.secondaryContainer,
            content = MaterialTheme.colorScheme.onSecondaryContainer,
            minHeight = 48.dp,
            modifier = modifier.testTag(Tags.MANAGE_STRIP),
            trailing = {
                TextButton(
                    onClick = onCancel,
                    colors = ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.primary),
                    modifier = Modifier.testTag(Tags.MANAGE_CANCEL),
                ) { Text(stringResource(R.string.manage_cancel)) }
            },
        )
        is StripState.Problem -> ProblemBanner(
            leading = { Icon(painterResource(R.drawable.ic_error), contentDescription = null, modifier = Modifier.size(24.dp)) },
            title = state.text,
            detail = null,
            container = MaterialTheme.colorScheme.errorContainer,
            content = MaterialTheme.colorScheme.onErrorContainer,
            minHeight = 48.dp,
            modifier = modifier.testTag(Tags.MANAGE_STRIP),
            trailing = {
                IconButton(onClick = onDismiss, modifier = Modifier.testTag(Tags.MANAGE_DISMISS)) {
                    Icon(painterResource(R.drawable.ic_close), contentDescription = stringResource(R.string.manage_dismiss_problem))
                }
            },
        )
    }
}
