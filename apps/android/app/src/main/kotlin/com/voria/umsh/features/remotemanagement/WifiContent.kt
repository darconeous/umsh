package com.voria.umsh.features.remotemanagement

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import com.voria.umsh.R
import com.voria.umsh.app.Tags
import com.voria.umsh.core.MobileHeardNetworkRecord
import com.voria.umsh.core.MobileManagementDraft
import com.voria.umsh.core.UlcpManageCategory
import com.voria.umsh.core.UlcpWifiNetworkRecord
import com.voria.umsh.designsystem.ConfirmDialog
import com.voria.umsh.designsystem.SectionHeader
import com.voria.umsh.designsystem.SignalPresentation
import com.voria.umsh.designsystem.isolated
import com.voria.umsh.designsystem.readAs
import com.voria.umsh.designsystem.reasonText
import com.voria.umsh.features.remotemanagement.fields.NotReadRow
import com.voria.umsh.features.remotemanagement.fields.RowProblems
import com.voria.umsh.features.remotemanagement.fields.ToggleRow
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import com.voria.umsh.designsystem.ReflowingRow
import com.voria.umsh.designsystem.RowTrailing

/** What the Wi-Fi page does at once, and the dialogs it opens above itself. */
class WifiActions(
    val onScan: () -> Unit,
    val onJoinKnown: (ssid: ByteArray) -> Unit,
    val onDisconnect: () -> Unit,
    val onAutoJoin: (ssid: ByteArray, on: Boolean) -> Unit,
    val onForget: (ssid: ByteArray) -> Unit,
    val onOpenNetwork: (ssid: ByteArray, kind: WifiDialogKind, offered: Int?) -> Unit,
)

/**
 * Wi-Fi (`manage-connectivity.svg` 2; iOS `RemoteWifiScreen`): whether
 * the station is on, what it is connected to, the networks it knows, and
 * what it hears now. Stored networks join on tap; each one's menu has
 * Edit, Join automatically, Disconnect and Forget. Nearby lists what the
 * device hears, not this phone, and tapping one opens Join network. A
 * device that can only scan shows Nearby alone: the difference is read
 * off what the device answered, so a device that grows a station grows
 * the page. Turning Wi-Fi off asks on Apply over the mesh.
 */
@Composable
internal fun ColumnScope.WifiContent(
    page: CategoryPage,
    actions: WifiActions,
    onEdit: ((MobileManagementDraft) -> MobileManagementDraft) -> Unit,
) {
    val draft = (page.draft as? MobileManagementDraft.Wifi)?.draft
    val problems = RowProblems(page.view.writeRefusals[UlcpManageCategory.WIFI].orEmpty(), page.review)
    val properties = page.reading?.properties
    val record = page.view.record
    val locale = EditorText.locale()
    var forgetting by rememberSaveable { mutableStateOf<String?>(null) }

    if (record.supportsWifiStation) {
        ToggleRow(
            title = stringResource(R.string.manage_wifi_enabled),
            field = draft?.enabled,
            problem = draft?.let { problems[it.enabled.propertyId] },
            tag = Tags.manageProperty(PropertyIds.all.wifiEnabled),
        ) { on ->
            onEdit { current ->
                (current as? MobileManagementDraft.Wifi)?.let { MobileManagementDraft.Wifi(it.draft.copy(enabled = it.draft.enabled.copy(value = on))) }
                    ?: current
            }
        }

        // Connection: live, it follows the device, which chooses by itself.
        SectionHeader(stringResource(R.string.manage_wifi_section_connection))
        val current = properties?.wifiNetwork?.takeIf { it.isNotEmpty() }
        current?.let { ReadingRow(stringResource(R.string.manage_wifi_network), ssidText(it), tag = Tags.MANAGE_WIFI_CURRENT) }
        val link = properties?.wifiLink
        val status = if (link == null) {
            stringResource(R.string.manage_value_not_read)
        } else {
            val state = stringResource(ConnectivityText.linkState(link.state.toInt()))
            // The reason is worth showing only while trying: one that is up
            // has none, and one that is down carries why it last stopped.
            ConnectivityText.linkReason(link.reason.toInt())?.let { stringResource(R.string.manage_wifi_detail, state, stringResource(it)) } ?: state
        }
        ReadingRow(stringResource(R.string.manage_wifi_status), status, tag = Tags.MANAGE_WIFI_STATUS)
        link?.bssid?.let { ReadingRow(stringResource(R.string.manage_wifi_access_point), isolated(ValueFormats.macText(it)), machine = true) }
        link?.frequencyMhz?.let { ReadingRow(stringResource(R.string.manage_wifi_channel), channelText(it.toInt(), locale)) }
        properties?.wifiRssiDbm?.let {
            ReadingRow(
                stringResource(R.string.manage_wifi_signal),
                stringResource(R.string.details_dbm, ValueFormats.integer(it.toLong(), locale)),
                spoken = SignalPresentation.dbmSpoken(LocalResources.current, it.toInt(), locale),
            )
        }
        properties?.wifiMac?.takeIf { it.isNotEmpty() }?.let {
            ReadingRow(stringResource(R.string.manage_wifi_address), isolated(ValueFormats.macText(it)), machine = true)
        }
        Freshness(page)

        SectionHeader(stringResource(R.string.manage_wifi_section_networks))
        val networks = properties?.wifiNetworks
        val answered = page.reading?.record?.answered?.contains(PropertyIds.all.wifiNetworks) == true
        when {
            !answered || networks == null -> NotReadRow(stringResource(R.string.manage_wifi_section_networks), Tags.MANAGE_WIFI_NETWORKS_NOT_READ)
            networks.isEmpty() -> PlainLine(stringResource(R.string.manage_wifi_no_networks), Tags.MANAGE_WIFI_NO_NETWORKS)
            else -> networks.forEachIndexed { index, network ->
                StoredNetworkRow(
                    network = network,
                    index = index,
                    isCurrent = current != null && network.ssid.contentEquals(current),
                    stationOn = properties.wifiEnabled == true,
                    busy = page.busy,
                    actions = actions,
                    onForget = { forgetting = ValueFormats.hex(network.ssid) },
                )
            }
        }
        ActionButton(stringResource(R.string.manage_wifi_add_hidden), Tags.MANAGE_WIFI_ADD_HIDDEN) {
            actions.onOpenNetwork(ByteArray(0), WifiDialogKind.Add, null)
        }
    }

    // Nearby: what the device hears, never this phone.
    SectionHeader(stringResource(R.string.manage_wifi_section_nearby))
    val heard = record.heardNetworks
    heard.forEachIndexed { index, network -> HeardNetworkRow(network, index, record.supportsWifiStation, locale, actions) }
    if (properties?.wifiScanning == true) {
        Row(
            Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 12.dp).semantics(mergeDescendants = true) { liveRegion = LiveRegionMode.Polite }
                .testTag(Tags.MANAGE_WIFI_SCANNING),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp)
            Text(
                stringResource(R.string.manage_wifi_scanning),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(start = 12.dp),
            )
        }
    } else {
        ActionButton(
            stringResource(if (heard.isEmpty()) R.string.manage_wifi_scan else R.string.manage_wifi_scan_again),
            Tags.MANAGE_WIFI_SCAN,
            enabled = !page.busy,
            onClick = actions.onScan,
        )
    }
    if (!record.supportsWifiStation) Freshness(page)

    forgetting?.let { hex ->
        ConfirmDialog(
            title = stringResource(R.string.manage_wifi_forget_title),
            body = stringResource(R.string.manage_wifi_forget_body),
            confirm = stringResource(R.string.manage_wifi_forget_confirm),
            onConfirm = {
                forgetting = null
                actions.onForget(ValueFormats.octets(hex))
            },
            onDismiss = { forgetting = null },
        )
    }
}

/**
 * One stored network (board 2): tapping it joins it now; its menu has
 * Edit…, Join automatically, Disconnect (the current one only) and
 * Forget…. Its subtitle is the weakest security it accepts, "Hidden" when
 * hidden, and "Joins only when chosen" when the device never picks it.
 */
@Composable
private fun StoredNetworkRow(
    network: UlcpWifiNetworkRecord,
    index: Int,
    isCurrent: Boolean,
    stationOn: Boolean,
    busy: Boolean,
    actions: WifiActions,
    onForget: () -> Unit,
) {
    var menu by rememberSaveable { mutableStateOf(false) }
    val details = buildList {
        add(reasonText(ConnectivityText.security(network.security.toInt())))
        if (network.hidden) add(stringResource(R.string.manage_wifi_hidden))
        if (!network.autoJoin) add(stringResource(R.string.manage_wifi_joins_when_chosen))
    }
    ReflowingRow(
        headlineContent = { WifiName(network.ssid) },
        supportingContent = { Text(dotted(details)) },
        leadingContent = { Icon(painterResource(R.drawable.ic_wifi), contentDescription = null) },
        trailing = RowTrailing.Beside,
        trailingContent = {
            Box {
                IconButton(onClick = { menu = true }, enabled = !busy, modifier = Modifier.testTag(Tags.manageWifiOptions(index))) {
                    Icon(painterResource(R.drawable.ic_more_vert), contentDescription = stringResource(R.string.manage_wifi_options))
                }
                DropdownMenu(expanded = menu, onDismissRequest = { menu = false }, modifier = Modifier.testTag(Tags.MANAGE_WIFI_MENU)) {
                    DropdownMenuItem(
                        text = { Text(stringResource(R.string.manage_wifi_edit)) },
                        onClick = {
                            menu = false
                            actions.onOpenNetwork(network.ssid, WifiDialogKind.Edit, null)
                        },
                        modifier = Modifier.testTag(Tags.MANAGE_WIFI_MENU_EDIT),
                    )
                    DropdownMenuItem(
                        text = { Text(stringResource(R.string.manage_wifi_auto_join)) },
                        trailingIcon = { Checkbox(checked = network.autoJoin, onCheckedChange = null) },
                        onClick = {
                            menu = false
                            actions.onAutoJoin(network.ssid, !network.autoJoin)
                        },
                        modifier = Modifier.testTag(Tags.MANAGE_WIFI_MENU_AUTO_JOIN),
                    )
                    if (isCurrent) {
                        DropdownMenuItem(
                            text = { Text(stringResource(R.string.manage_wifi_disconnect)) },
                            onClick = {
                                menu = false
                                actions.onDisconnect()
                            },
                            modifier = Modifier.testTag(Tags.MANAGE_WIFI_MENU_DISCONNECT),
                        )
                    }
                    DropdownMenuItem(
                        text = { Text(stringResource(R.string.manage_wifi_forget), color = MaterialTheme.colorScheme.error) },
                        onClick = {
                            menu = false
                            onForget()
                        },
                        modifier = Modifier.testTag(Tags.MANAGE_WIFI_MENU_FORGET),
                    )
                }
            }
        },
        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
        modifier = Modifier
            .clickable(
                enabled = stationOn && !isCurrent && !busy,
                role = Role.Button,
                onClickLabel = stringResource(R.string.manage_wifi_join),
            ) { actions.onJoinKnown(network.ssid) }
            .testTag(Tags.manageWifiNetwork(index)),
    )
}

/** One network a scan heard, by its strongest access point, and whether the device already knows it. */
@Composable
private fun HeardNetworkRow(heard: MobileHeardNetworkRecord, index: Int, joinable: Boolean, locale: java.util.Locale, actions: WifiActions) {
    val result = heard.result
    val details = buildList {
        add(reasonText(ConnectivityText.offeredSecurity(result.modes.toInt())))
        add(channelText(result.frequencyMhz.toInt(), locale, short = true))
        if (heard.isKnown) add(stringResource(R.string.manage_wifi_in_your_networks))
    }
    ReflowingRow(
        headlineContent = { WifiName(result.ssid) },
        supportingContent = { Text(dotted(details)) },
        leadingContent = { Icon(painterResource(R.drawable.ic_wifi), contentDescription = null) },
        trailingContent = {
            Text(
                stringResource(R.string.details_dbm, ValueFormats.integer(result.rssiDbm.toLong(), locale)),
                Modifier.readAs(SignalPresentation.dbmSpoken(LocalResources.current, result.rssiDbm.toInt(), locale)),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        },
        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
        modifier = Modifier
            .then(
                if (joinable) {
                    Modifier.clickable(role = Role.Button, onClickLabel = stringResource(R.string.manage_wifi_join_title)) {
                        val kind = if (result.ssid.isEmpty()) WifiDialogKind.Add else WifiDialogKind.Join
                        actions.onOpenNetwork(result.ssid, kind, result.modes.toInt())
                    }
                } else {
                    Modifier
                },
            )
            .semantics(mergeDescendants = true) {}
            .testTag(Tags.manageWifiHeard(index)),
    )
}

/** A line of plain secondary text where a list has nothing in it. */
@Composable
internal fun PlainLine(text: String, tag: String) {
    Text(
        text,
        style = MaterialTheme.typography.bodyMedium,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp).testTag(tag),
    )
}

/** Details joined with the boards' middle dot. */
@Composable
private fun dotted(parts: List<String>): String {
    val resources = LocalResources.current
    return parts.reduceOrNull { joined, part -> resources.getString(R.string.manage_wifi_detail, joined, part) }.orEmpty()
}

/**
 * A channel as a router's settings page writes it: "6 (2437 MHz)" in the
 * Channel row, "Channel 36" in a scan row's details ([short]); the
 * frequency alone off the channels the arithmetic covers.
 */
@Composable
private fun channelText(frequencyMhz: Int, locale: java.util.Locale, short: Boolean = false): String {
    val megahertz = ValueFormats.megahertz(frequencyMhz, locale)
    val channel = ValueFormats.wifiChannel(frequencyMhz) ?: return megahertz
    val number = ValueFormats.integer(channel.toLong(), locale)
    return if (short) stringResource(R.string.manage_wifi_channel_short, number) else stringResource(R.string.manage_wifi_channel_value, number, megahertz)
}

/**
 * An SSID, shown so it cannot be mistaken for something it is not (iOS
 * `WifiNameLabel`): as text only where every octet really is text, else
 * as hex in a monospace face; "Hidden network" for none.
 */
@Composable
internal fun WifiName(ssid: ByteArray) {
    val readable = SsidText.readable(ssid)
    when {
        ssid.isEmpty() -> Text(stringResource(R.string.manage_wifi_hidden_network), color = MaterialTheme.colorScheme.onSurfaceVariant)
        readable != null -> Text(readable)
        else -> Text(isolated(ValueFormats.hex(ssid)), fontFamily = FontFamily.Monospace)
    }
}

/** [WifiName] as plain text, for a value row. */
@Composable
internal fun ssidText(ssid: ByteArray): String = when {
    ssid.isEmpty() -> stringResource(R.string.manage_wifi_hidden_network)
    else -> SsidText.readable(ssid) ?: isolated(ValueFormats.hex(ssid))
}

/** Whether an SSID's octets are text (iOS `WifiNameLabel.readableText`). */
object SsidText {
    /**
     * The SSID as text, where every octet of it is: valid UTF-8 with no
     * control, format or unassigned characters. A name carrying a line
     * break or a direction override renders as something other than what
     * it says, which is why this check is here. Null otherwise.
     */
    fun readable(ssid: ByteArray): String? {
        if (ssid.isEmpty()) return null
        val text = try {
            Charsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(ssid))
                .toString()
        } catch (error: java.nio.charset.CharacterCodingException) {
            return null
        }
        val unsafe = text.codePoints().anyMatch { point ->
            when (Character.getType(point)) {
                Character.CONTROL.toInt(), Character.FORMAT.toInt(), Character.UNASSIGNED.toInt(), Character.SURROGATE.toInt() -> true
                else -> false
            }
        }
        return if (unsafe) null else text
    }
}
