package com.voria.umsh.features.remotemanagement

import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.voria.umsh.R
import com.voria.umsh.app.Tags
import com.voria.umsh.designsystem.ActionRow
import com.voria.umsh.designsystem.ConfirmDialog
import com.voria.umsh.designsystem.SectionHeader

/**
 * Statistics (undrawn; iOS `RemoteStatisticsScreen`): traffic since the
 * device started or its counters were last reset. Forwarding and MeshCore
 * show only when the device counts them. Duty cycle sits beside the
 * tallies but is a rolling measurement, so Reset counters never touches it.
 */
@Composable
internal fun ColumnScope.StatisticsContent(page: CategoryPage, onReset: () -> Unit) {
    val locale = LocalConfiguration.current.locales[0]
    val stats = page.reading?.properties
    var confirming by rememberSaveable { mutableStateOf(false) }
    fun count(value: UInt) = ValueFormats.integer(value.toLong(), locale)
    fun duty(value: UShort) = ValueFormats.dutyCycle(value.toInt(), locale)

    SectionHeader(stringResource(R.string.manage_stats_transmit))
    stats?.statTxPackets?.let { ReadingRow(stringResource(R.string.manage_stats_packets), count(it)) }
    stats?.statTxChannelBusy?.let { ReadingRow(stringResource(R.string.manage_stats_channel_busy), count(it)) }
    stats?.dutyCycleNow?.let { ReadingRow(stringResource(R.string.manage_stats_duty_cycle), duty(it)) }
    if (stats?.statTxPackets == null && stats?.statTxChannelBusy == null && stats?.dutyCycleNow == null) EmptyReading()
    Freshness(page)

    SectionHeader(stringResource(R.string.manage_stats_receive))
    stats?.statRxPackets?.let { ReadingRow(stringResource(R.string.manage_stats_umsh_packets), count(it)) }
    stats?.statRxBadCrc?.let { ReadingRow(stringResource(R.string.manage_stats_bad_crc), count(it)) }
    stats?.statRxNonUmsh?.let { ReadingRow(stringResource(R.string.manage_stats_non_umsh), count(it)) }
    stats?.statRxAccepted?.let { ReadingRow(stringResource(R.string.manage_stats_for_this_node), count(it)) }
    stats?.rxDutyCycle?.let { ReadingRow(stringResource(R.string.manage_stats_airtime_heard), duty(it)) }
    stats?.repeatersHeard?.let { ReadingRow(stringResource(R.string.manage_stats_repeaters_heard), count(it.toUInt())) }

    if (stats != null && (stats.statForwarded != null || stats.statForwardDropped != null || stats.statForwardCancelled != null)) {
        SectionHeader(stringResource(R.string.manage_stats_forwarding))
        stats.statForwarded?.let { ReadingRow(stringResource(R.string.manage_stats_forwarded), count(it)) }
        stats.statForwardDropped?.let { ReadingRow(stringResource(R.string.manage_stats_policy_dropped), count(it)) }
        stats.statForwardCancelled?.let { ReadingRow(stringResource(R.string.manage_stats_canceled), count(it)) }
    }

    if (stats != null &&
        (
            stats.statMeshcoreSeen != null || stats.statMeshcoreForwardedRouted != null ||
                stats.statMeshcoreForwardedFlood != null || stats.statMeshcoreDeclined != null
            )
    ) {
        SectionHeader(stringResource(R.string.manage_stats_meshcore))
        stats.statMeshcoreSeen?.let { ReadingRow(stringResource(R.string.manage_stats_seen), count(it)) }
        stats.statMeshcoreForwardedRouted?.let { ReadingRow(stringResource(R.string.manage_stats_forwarded_routed), count(it)) }
        stats.statMeshcoreForwardedFlood?.let { ReadingRow(stringResource(R.string.manage_stats_forwarded_flood), count(it)) }
        stats.statMeshcoreDeclined?.let { ReadingRow(stringResource(R.string.manage_stats_declined), count(it)) }
    }

    // iOS gives the device-wide rows no heading; a rule sets them apart.
    HorizontalDivider(Modifier.padding(top = 8.dp))
    stats?.statRadioResets?.let { ReadingRow(stringResource(R.string.manage_stats_radio_resets), count(it)) }
    val uptimeRead = stats?.uptimeSeconds
    val uptimeAt = page.reading?.receivedAtMs?.get(PropertyIds.all.uptime)
    if (uptimeRead != null && uptimeAt != null) {
        // Uptime advances a second per second, so it keeps counting from
        // the read; a stopped counter would read as a device that had just
        // restarted.
        val now = tickingMillis()
        ReadingRow(
            stringResource(R.string.manage_stats_uptime),
            ValueFormats.uptime(ValueFormats.elapsedUptime(uptimeRead.toLong(), uptimeAt, now), locale),
            tag = Tags.MANAGE_UPTIME,
        )
    }
    ActionRow(
        stringResource(R.string.manage_stats_reset),
        MaterialTheme.colorScheme.error,
        Tags.MANAGE_RESET_COUNTERS,
        enabled = page.reading?.record?.canResetCounters == true && !page.busy,
    ) { confirming = true }

    if (confirming) {
        ConfirmDialog(
            title = stringResource(R.string.manage_stats_reset_title),
            body = stringResource(R.string.manage_stats_reset_body),
            confirm = stringResource(R.string.manage_stats_reset_confirm),
            onConfirm = {
                confirming = false
                onReset()
            },
            onDismiss = { confirming = false },
        )
    }
}
