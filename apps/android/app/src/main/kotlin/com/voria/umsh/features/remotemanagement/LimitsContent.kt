package com.voria.umsh.features.remotemanagement

import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import com.voria.umsh.R
import com.voria.umsh.app.Tags
import com.voria.umsh.core.MobileDeviceLimitsDraft
import com.voria.umsh.core.MobileManagementDraft
import com.voria.umsh.core.MobileManagementOutcome
import com.voria.umsh.core.UlcpManageCategory
import com.voria.umsh.core.draftChoiceLists
import com.voria.umsh.core.limitsPinAcceptable
import com.voria.umsh.designsystem.ActionRow
import com.voria.umsh.designsystem.ConfirmDialog
import com.voria.umsh.designsystem.SectionHeader
import com.voria.umsh.designsystem.UmshAlertDialog
import com.voria.umsh.features.remotemanagement.fields.ChoiceRow
import com.voria.umsh.features.remotemanagement.fields.RowProblems
import com.voria.umsh.features.remotemanagement.fields.choiceItems
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.launch

/**
 * Limits (iOS `RemoteLimitsScreen`): how far the device's own interface
 * is limited, a setting applied like any other, and the PIN that lifts
 * the limits there. The PIN is write-only: typed in a dialog, sent at
 * once, never staged, read back, kept or logged. The dialog closes once
 * the device took it, and keeps what was typed when it did not.
 */
@Composable
internal fun ColumnScope.LimitsContent(
    page: CategoryPage,
    onSetPin: (String) -> Deferred<MobileManagementOutcome>?,
    onEdit: ((MobileManagementDraft) -> MobileManagementDraft) -> Unit,
) {
    val draft = (page.draft as? MobileManagementDraft.DeviceLimits)?.draft
    val problems = RowProblems(page.view.writeRefusals[UlcpManageCategory.LIMITS].orEmpty(), page.review)
    val resources = LocalResources.current
    val edit: ((MobileDeviceLimitsDraft) -> MobileDeviceLimitsDraft) -> Unit = { change ->
        onEdit { current ->
            (current as? MobileManagementDraft.DeviceLimits)?.let { MobileManagementDraft.DeviceLimits(change(it.draft)) } ?: current
        }
    }
    var settingPin by rememberSaveable { mutableStateOf(false) }
    var sendingPin by remember { mutableStateOf(false) }
    var removingPin by rememberSaveable { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    val wrapped = page.draft as? MobileManagementDraft.DeviceLimits
    val choices = remember(wrapped) { wrapped?.let(::draftChoiceLists).orEmpty().associate { it.propertyId to it.list } }

    ChoiceRow(
        title = stringResource(R.string.manage_limits_level),
        field = draft?.level,
        // A level from a newer device is listed as its own.
        items = choiceItems(draft?.let { choices[it.level.propertyId] }) { level ->
            LEVELS[level]?.let { resources.getString(it) } ?: level.toString()
        },
        problem = draft?.let { problems[it.level.propertyId] },
    ) { value -> edit { it.copy(level = it.level.copy(value = value)) } }
    Freshness(page)

    SectionHeader(stringResource(R.string.manage_limits_section_pin))
    ActionRow(
        stringResource(R.string.manage_limits_set_pin),
        MaterialTheme.colorScheme.primary,
        Tags.MANAGE_LIMITS_SET_PIN,
        enabled = !page.busy,
    ) { settingPin = true }
    ActionRow(
        stringResource(R.string.manage_limits_remove_pin),
        MaterialTheme.colorScheme.error,
        Tags.MANAGE_LIMITS_REMOVE_PIN,
        enabled = !page.busy,
    ) { removingPin = true }
    Text(
        stringResource(R.string.manage_limits_pin_footer),
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
    )

    if (settingPin) {
        LimitsPinDialog(
            sending = sendingPin,
            onSet = { pin ->
                val sending = onSetPin(pin)
                if (sending == null) {
                    settingPin = false
                } else {
                    sendingPin = true
                    scope.launch {
                        val outcome = try {
                            sending.await()
                        } finally {
                            sendingPin = false
                        }
                        if (outcome == MobileManagementOutcome.Done) settingPin = false
                    }
                }
            },
            onDismiss = { settingPin = false },
        )
    }
    if (removingPin) {
        ConfirmDialog(
            title = stringResource(R.string.manage_limits_remove_title),
            body = stringResource(R.string.manage_limits_remove_body),
            confirm = stringResource(R.string.manage_limits_remove_confirm),
            onConfirm = {
                removingPin = false
                onSetPin("")
            },
            onDismiss = { removingPin = false },
        )
    }
}

/**
 * Type a new PIN. Held in plain `remember`, never `rememberSaveable`, so
 * it is not written into saved instance state; digits only, at most 8.
 */
@Composable
private fun LimitsPinDialog(sending: Boolean, onSet: (String) -> Unit, onDismiss: () -> Unit) {
    var pin by remember { mutableStateOf("") }
    val focus = remember { FocusRequester() }
    LaunchedEffect(Unit) { focus.requestFocus() }
    val acceptable = !sending && pin.isNotEmpty() && limitsPinAcceptable(pin)
    UmshAlertDialog(
        onDismissRequest = onDismiss,
        modifier = Modifier.testTag(Tags.MANAGE_LIMITS_PIN_DIALOG),
        title = stringResource(R.string.manage_limits_pin_title),
        field = {
            OutlinedTextField(
                value = pin,
                onValueChange = { typed -> pin = typed.filter { it in '0'..'9' }.take(PIN_MAX_DIGITS) },
                label = { Text(stringResource(R.string.manage_limits_pin_label)) },
                supportingText = { Text(stringResource(R.string.manage_limits_pin_supporting)) },
                singleLine = true,
                enabled = !sending,
                visualTransformation = PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(
                    keyboardType = KeyboardType.NumberPassword,
                    autoCorrectEnabled = false,
                    imeAction = ImeAction.Done,
                ),
                keyboardActions = KeyboardActions(onDone = { if (acceptable) onSet(pin) }),
                modifier = Modifier.fillMaxWidth().focusRequester(focus).testTag(Tags.MANAGE_LIMITS_PIN_FIELD),
            )
        },
        dismissButton = {
            TextButton(onClick = onDismiss, enabled = !sending, modifier = Modifier.testTag(Tags.CONFIRM_CANCEL)) {
                Text(stringResource(R.string.dialog_cancel))
            }
        },
        confirmButton = {
            TextButton(onClick = { onSet(pin) }, enabled = acceptable, modifier = Modifier.testTag(Tags.CONFIRM_ACTION)) {
                Text(stringResource(R.string.manage_limits_pin_set))
            }
        },
    )
}

/** The longest PIN the device takes; the core judges the rest. */
private const val PIN_MAX_DIGITS = 8

private val LEVELS = mapOf(
    0L to R.string.manage_limits_off,
    1L to R.string.manage_limits_settings,
    2L to R.string.manage_limits_supervised,
)
