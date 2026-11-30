package com.voria.umsh.features.settings

import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.layout.fillMaxWidth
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

/**
 * Edit name (`identity.svg` board 4): the Welcome page's field and line.
 * Drawn above the keyboard: the dialog is laid out edge to edge and padded
 * for the IME, and its content scrolls, so Save and Cancel stay reachable
 * at any text size.
 */
@Composable
fun EditNameDialog(
    text: String,
    saving: Boolean,
    onChange: (String) -> Unit,
    onSave: () -> Unit,
    onDismiss: () -> Unit,
) {
    val focus = remember { FocusRequester() }
    LaunchedEffect(Unit) { focus.requestFocus() }
    UmshAlertDialog(
        onDismissRequest = onDismiss,
        modifier = Modifier.testTag(Tags.EDIT_NAME_DIALOG),
        title = stringResource(R.string.edit_name_title),
        field = {
            OutlinedTextField(
                value = text,
                onValueChange = onChange,
                label = { Text(stringResource(R.string.name_label)) },
                supportingText = { Text(stringResource(R.string.name_supporting)) },
                singleLine = true,
                keyboardOptions = KeyboardOptions(
                    capitalization = KeyboardCapitalization.Words,
                    autoCorrectEnabled = false,
                    imeAction = ImeAction.Done,
                ),
                keyboardActions = KeyboardActions(onDone = { onSave() }),
                modifier = Modifier.fillMaxWidth().focusRequester(focus).testTag(Tags.EDIT_NAME_FIELD),
            )
        },
        dismissButton = {
            TextButton(onClick = onDismiss, modifier = Modifier.testTag(Tags.CONFIRM_CANCEL)) {
                Text(stringResource(R.string.dialog_cancel))
            }
        },
        confirmButton = {
            TextButton(onClick = onSave, enabled = !saving, modifier = Modifier.testTag(Tags.CONFIRM_ACTION)) {
                Text(stringResource(R.string.action_save))
            }
        },
    )
}
