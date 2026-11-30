package com.voria.umsh.features.peers

import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import com.voria.umsh.R
import com.voria.umsh.app.Tags
import com.voria.umsh.designsystem.UmshAlertDialog
import com.voria.umsh.designsystem.userIsolated

/**
 * Rename (`peer-page.svg` 6): the field starts with the current name; the
 * line under it is what the node calls itself, which an empty name falls
 * back to. Drawn above the keyboard, as Edit name is. A channel's Alias
 * (`channels.svg` 10) is the same dialog under its own [title], with the
 * channel's name as the field's placeholder ([placeholder]) and no line.
 */
@Composable
fun RenameDialog(
    text: String,
    advertisedName: String?,
    onChange: (String) -> Unit,
    onSave: () -> Unit,
    onDismiss: () -> Unit,
    title: String = stringResource(R.string.rename_title),
    label: String = stringResource(R.string.rename_label),
    placeholder: String? = advertisedName,
) {
    val focus = remember { FocusRequester() }
    LaunchedEffect(Unit) { runCatching { focus.requestFocus() } }
    UmshAlertDialog(
        onDismissRequest = onDismiss,
        modifier = Modifier.testTag(Tags.RENAME_DIALOG),
        title = title,
        field = {
            OutlinedTextField(
                value = text,
                onValueChange = onChange,
                label = { Text(label) },
                placeholder = placeholder?.let { { Text(it) } },
                supportingText = advertisedName?.let { { Text(stringResource(R.string.rename_calls_itself, userIsolated(it))) } },
                singleLine = true,
                keyboardOptions = KeyboardOptions(
                    capitalization = KeyboardCapitalization.Words,
                    autoCorrectEnabled = false,
                    imeAction = ImeAction.Done,
                ),
                keyboardActions = KeyboardActions(onDone = { onSave() }),
                modifier = Modifier.fillMaxWidth().focusRequester(focus).testTag(Tags.RENAME_FIELD),
            )
        },
        dismissButton = {
            TextButton(onClick = onDismiss, modifier = Modifier.testTag(Tags.CONFIRM_CANCEL)) {
                Text(stringResource(R.string.dialog_cancel))
            }
        },
        confirmButton = {
            TextButton(onClick = onSave, modifier = Modifier.testTag(Tags.CONFIRM_ACTION)) {
                Text(stringResource(R.string.action_save))
            }
        },
    )
}
