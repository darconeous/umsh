package com.voria.umsh.features.remotemanagement

import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.res.stringResource
import com.voria.umsh.R
import com.voria.umsh.app.Tags
import com.voria.umsh.core.MobileBluetoothDraft
import com.voria.umsh.core.MobileManagementDraft
import com.voria.umsh.core.UlcpManageCategory
import com.voria.umsh.designsystem.ActionRow
import com.voria.umsh.designsystem.ConfirmDialog
import com.voria.umsh.designsystem.SectionHeader
import com.voria.umsh.designsystem.isolated
import com.voria.umsh.features.remotemanagement.fields.NotReadRow
import com.voria.umsh.features.remotemanagement.fields.RowProblems
import com.voria.umsh.features.remotemanagement.fields.ToggleRow

/**
 * Bluetooth (`manage-connectivity.svg` 1; iOS `RemoteBluetoothScreen`):
 * whether the device can be reached over it, how many phones are paired,
 * and the two things worth doing to that list. Pairing mode and Clear
 * pairings appear only when the device reports its pairings. Turning
 * Bluetooth off and opening pairing confirm on Apply, in the words of the
 * link the page is on ([ConnectivityText.warning]); Clear pairings
 * confirms at once and is never staged.
 */
@Composable
internal fun ColumnScope.BluetoothContent(
    page: CategoryPage,
    onClear: () -> Unit,
    onEdit: ((MobileManagementDraft) -> MobileManagementDraft) -> Unit,
) {
    val draft = (page.draft as? MobileManagementDraft.Bluetooth)?.draft
    val problems = RowProblems(page.view.writeRefusals[UlcpManageCategory.BLUETOOTH].orEmpty(), page.review)
    val properties = page.reading?.properties
    val pairings = page.view.record.supportsBluetoothPairing
    val edit: ((MobileBluetoothDraft) -> MobileBluetoothDraft) -> Unit = { change ->
        onEdit { current -> (current as? MobileManagementDraft.Bluetooth)?.let { MobileManagementDraft.Bluetooth(change(it.draft)) } ?: current }
    }
    var clearing by rememberSaveable { mutableStateOf(false) }

    ToggleRow(
        title = stringResource(R.string.manage_bluetooth_enabled),
        field = draft?.enabled,
        problem = draft?.let { problems[it.enabled.propertyId] },
        tag = Tags.manageProperty(PropertyIds.all.bleEnabled),
    ) { on -> edit { it.copy(enabled = it.enabled.copy(value = on)) } }

    SectionHeader(stringResource(R.string.manage_bluetooth_section_status))
    if (pairings) {
        val count = properties?.bleBondCount
        if (count != null) {
            ReadingRow(
                stringResource(R.string.manage_bluetooth_paired),
                ValueFormats.integer(count.toLong(), EditorText.locale()),
                tag = Tags.MANAGE_BLUETOOTH_PAIRED,
            )
        } else {
            NotReadRow(stringResource(R.string.manage_bluetooth_paired), Tags.MANAGE_BLUETOOTH_PAIRED)
        }
    }
    // Over the mesh, the only way to ask whether someone else is on the
    // device; over its own Bluetooth it can only say yes.
    val link = properties?.bleLink
    ReadingRow(
        stringResource(R.string.manage_bluetooth_connected),
        stringResource(
            when {
                link == null -> R.string.manage_value_not_read
                link.toInt() == 0 -> R.string.manage_no
                else -> R.string.manage_yes
            },
        ),
        tag = Tags.MANAGE_BLUETOOTH_CONNECTED,
    )
    properties?.bleAddress?.let {
        val address = ValueFormats.macText(it)
        CopyableRow(
            stringResource(R.string.manage_bluetooth_address),
            copy = address,
            tag = Tags.MANAGE_BLUETOOTH_ADDRESS,
            machine = isolated(address),
            action = R.string.action_copy_address,
            notice = R.string.copied_address,
        )
    }
    Freshness(page)

    if (pairings) {
        SectionHeader(stringResource(R.string.manage_bluetooth_section_pairing))
        ToggleRow(
            title = stringResource(R.string.manage_bluetooth_pairing_mode),
            field = draft?.pairing,
            problem = draft?.let { problems[it.pairing.propertyId] },
            tag = Tags.manageProperty(PropertyIds.all.blePairing),
        ) { on -> edit { it.copy(pairing = it.pairing.copy(value = on)) } }
        ActionRow(
            stringResource(R.string.manage_bluetooth_clear),
            MaterialTheme.colorScheme.error,
            Tags.MANAGE_BLUETOOTH_CLEAR,
            enabled = !page.busy,
        ) { clearing = true }
    }

    if (clearing) {
        val resources = LocalResources.current
        ConfirmDialog(
            title = stringResource(R.string.manage_bluetooth_clear_title),
            body = clearWarning(resources, page.view.record.usesBluetooth, properties?.bleBondCount?.toInt() ?: 0),
            confirm = stringResource(R.string.manage_bluetooth_clear_confirm),
            onConfirm = {
                clearing = false
                onClear()
            },
            onDismiss = { clearing = false },
        )
    }
}

/**
 * What clearing costs, which is not the same on every link (iOS
 * `clearWarning`): over the device's own Bluetooth this phone is among
 * the phones forgotten. A count of none is an unknown count.
 */
internal fun clearWarning(resources: android.content.res.Resources, overThisLink: Boolean, paired: Int): String = when {
    overThisLink && paired == 0 -> resources.getString(R.string.manage_bluetooth_clear_this_link_unknown)
    overThisLink -> resources.getQuantityString(R.plurals.manage_bluetooth_clear_this_link, paired, paired)
    paired == 0 -> resources.getString(R.string.manage_bluetooth_clear_other_link_unknown)
    else -> resources.getQuantityString(R.plurals.manage_bluetooth_clear_other_link, paired, paired)
}
