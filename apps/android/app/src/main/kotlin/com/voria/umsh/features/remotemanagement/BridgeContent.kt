package com.voria.umsh.features.remotemanagement

import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.voria.umsh.R
import com.voria.umsh.app.Tags
import com.voria.umsh.core.MobileBridgeDraft
import com.voria.umsh.core.MobileManagementDraft
import com.voria.umsh.core.UlcpManageCategory
import com.voria.umsh.core.inspectPublicIdentityBytes
import com.voria.umsh.designsystem.CanonicalAddress
import com.voria.umsh.designsystem.SectionHeader
import com.voria.umsh.designsystem.UmshColors
import com.voria.umsh.designsystem.ValueRow
import com.voria.umsh.designsystem.rememberCopier
import com.voria.umsh.features.remotemanagement.fields.IntegerRow
import com.voria.umsh.features.remotemanagement.fields.NotReadRow
import com.voria.umsh.features.remotemanagement.fields.OptionalIntegerRow
import com.voria.umsh.features.remotemanagement.fields.RowProblems
import com.voria.umsh.features.remotemanagement.fields.TextRow
import com.voria.umsh.features.remotemanagement.fields.ToggleRow

/**
 * Bridge (`manage-connectivity.svg` 5; iOS `RemoteBridgeScreen`): the
 * internet bridge, with its connection and the identity to authorize on
 * the server, and below it, on a device that has one, the local network
 * bridge with its IP multicast group and rate. A remote device's setting: Android's own
 * local network radio is another matter.
 */
@Composable
internal fun ColumnScope.BridgeContent(page: CategoryPage, onEdit: ((MobileManagementDraft) -> MobileManagementDraft) -> Unit) {
    val draft = (page.draft as? MobileManagementDraft.Bridge)?.draft
    val problems = RowProblems(page.view.writeRefusals[UlcpManageCategory.BRIDGE].orEmpty(), page.review)
    val properties = page.reading?.properties
    val offered = page.view.properties(UlcpManageCategory.BRIDGE)
    val hasServer = PropertyIds.all.bridgeEnabled in offered
    val hasLocal = PropertyIds.all.lanBearerGroup in offered
    val edit: ((MobileBridgeDraft) -> MobileBridgeDraft) -> Unit = { change ->
        onEdit { current -> (current as? MobileManagementDraft.Bridge)?.let { MobileManagementDraft.Bridge(change(it.draft)) } ?: current }
    }
    if (draft == null) {
        EmptyReading()
        Freshness(page)
        return
    }

    if (hasServer) {
        // A header only where there are two bridges to tell apart.
        if (hasLocal) SectionHeader(stringResource(R.string.manage_bridge_section_server))
        ToggleRow(
            title = stringResource(R.string.manage_bridge_enabled),
            field = draft.enabled,
            problem = problems[draft.enabled.propertyId],
            tag = Tags.manageProperty(PropertyIds.all.bridgeEnabled),
        ) { on -> edit { it.copy(enabled = it.enabled.copy(value = on)) } }
        TextRow(stringResource(R.string.manage_bridge_host), draft.host, problems[draft.host.propertyId], machine = true) { text ->
            edit { it.copy(host = it.host.copy(text = text)) }
        }
        IntegerRow(stringResource(R.string.manage_bridge_port), null, draft.port, problems[draft.port.propertyId]) { value ->
            edit { it.copy(port = it.port.copy(value = value)) }
        }
        TextRow(stringResource(R.string.manage_bridge_server_identity), draft.serverKey, problems[draft.serverKey.propertyId], address = true) { text ->
            edit { it.copy(serverKey = it.serverKey.copy(text = text)) }
        }

        SectionHeader(stringResource(R.string.manage_bridge_section_connection))
        val link = properties?.bridgeLink
        val state = link?.state?.toInt()
        ValueRow(stringResource(R.string.manage_bridge_status), tag = Tags.MANAGE_BRIDGE_STATUS) {
            Text(
                stringResource(ConnectivityText.bridgeState(state)),
                style = MaterialTheme.typography.bodyMedium,
                color = if (state == ConnectivityText.BRIDGE_CONNECTED) UmshColors.fixed.connected else MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        ConnectivityText.bridgeReason(link?.reason?.toInt())?.let { reason ->
            Text(
                stringResource(reason),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp).testTag(Tags.MANAGE_BRIDGE_REASON),
            )
        }
        val mode = properties?.repeaterMode
        ReadingRow(
            stringResource(R.string.manage_bridge_node),
            stringResource(
                when {
                    mode == null -> R.string.manage_value_not_read
                    mode.toInt() != 0 -> R.string.manage_bridge_node_repeater
                    else -> R.string.manage_bridge_node_leaf
                },
            ),
            tag = Tags.MANAGE_BRIDGE_NODE,
        )
        Freshness(page)

        SectionHeader(stringResource(R.string.manage_bridge_section_identity))
        val key = properties?.devKey
        val address = remember(key?.toList()) { key?.takeIf { it.isNotEmpty() }?.let { runCatching { inspectPublicIdentityBytes(it).canonicalAddress }.getOrNull() } }
        if (address != null) {
            val copier = rememberCopier()
            CanonicalAddress(
                address,
                modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp).testTag(Tags.MANAGE_BRIDGE_IDENTITY),
                textAlign = TextAlign.Start,
                copyable = false,
            )
            ActionButton(stringResource(R.string.manage_bridge_copy_identity), Tags.MANAGE_BRIDGE_COPY) {
                copier.copy(address, R.string.manage_bridge_identity_copied)
            }
            Text(
                stringResource(R.string.manage_bridge_authorize),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
            )
        } else {
            NotReadRow(stringResource(R.string.manage_bridge_section_identity), Tags.MANAGE_BRIDGE_IDENTITY)
        }
    }

    if (hasLocal) {
        SectionHeader(stringResource(R.string.manage_network_section_local))
        ToggleRow(
            title = stringResource(R.string.manage_network_section_local),
            field = draft.localEnabled,
            problem = problems[draft.localEnabled.propertyId],
            tag = Tags.manageProperty(PropertyIds.all.lanBearerEnabled),
        ) { on -> edit { it.copy(localEnabled = it.localEnabled.copy(value = on)) } }
        ReadingRow(stringResource(R.string.manage_network_status), stringResource(ConnectivityText.lanState(properties?.lanBearerState?.toInt())))
        TextRow(
            stringResource(R.string.manage_network_group),
            draft.group,
            problems[draft.group.propertyId],
            placeholder = stringResource(R.string.manage_network_default),
            machine = true,
            tag = Tags.MANAGE_BRIDGE_GROUP,
        ) { text -> edit { it.copy(group = it.group.copy(text = text)) } }
        OptionalIntegerRow(
            title = stringResource(R.string.manage_bridge_frames_per_minute),
            unit = null,
            field = draft.ingressLimit,
            problem = problems[draft.ingressLimit.propertyId],
            placeholder = stringResource(R.string.manage_network_default),
        ) { value -> edit { it.copy(ingressLimit = it.ingressLimit.copy(value = value)) } }
        if (!hasServer) Freshness(page)
    }
}
