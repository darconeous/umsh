package com.voria.umsh.features.remotemanagement

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.error
import androidx.compose.ui.semantics.semantics
import com.voria.umsh.R
import com.voria.umsh.app.Tags
import com.voria.umsh.core.MobileManagementDraft
import com.voria.umsh.core.MobileTimeDraft
import com.voria.umsh.core.UlcpManageCategory
import com.voria.umsh.designsystem.LocalTimeFormatting
import com.voria.umsh.designsystem.SectionHeader
import com.voria.umsh.designsystem.reasonText
import com.voria.umsh.features.remotemanagement.fields.NotReadRow
import com.voria.umsh.features.remotemanagement.fields.RowProblems
import com.voria.umsh.features.remotemanagement.fields.ToggleRow
import java.time.Instant
import com.voria.umsh.designsystem.ReflowingRow

/**
 * Time (`manage-connectivity.svg` 7; iOS `RemoteTimeScreen`): the device's
 * wall clock, where it is meant to be, how it writes the hour, and whether
 * the receiver may set the clock. The clock is live state, set from this
 * phone the moment Set from this phone is tapped and never part of Apply;
 * the zone, the clock format and the receiver's say are settings.
 */
@Composable
internal fun ColumnScope.TimeContent(
    page: CategoryPage,
    phoneRule: String,
    onSetClock: () -> Unit,
    onOpenZones: (String) -> Unit,
    onEdit: ((MobileManagementDraft) -> MobileManagementDraft) -> Unit,
) {
    val draft = (page.draft as? MobileManagementDraft.Time)?.draft
    val problems = RowProblems(page.view.writeRefusals[UlcpManageCategory.TIME].orEmpty(), page.review)
    val resources = LocalResources.current
    val locale = EditorText.locale()
    val formatting = LocalTimeFormatting.current
    val properties = page.reading?.properties
    val received = page.reading?.receivedAtMs.orEmpty()
    val edit: ((MobileTimeDraft) -> MobileTimeDraft) -> Unit = { change ->
        onEdit { current -> (current as? MobileManagementDraft.Time)?.let { MobileManagementDraft.Time(change(it.draft)) } ?: current }
    }

    // Uptime and the clock advance a second per second, so carrying them
    // forward from the read is as true as the read was.
    val now = tickingMillis()
    val uptime = properties?.uptimeSeconds
    val uptimeAt = received[PropertyIds.all.uptime]
    if (uptime != null && uptimeAt != null) {
        ReadingRow(
            stringResource(R.string.manage_time_uptime),
            ValueFormats.uptime(ValueFormats.elapsedUptime(uptime.toLong(), uptimeAt, now), locale),
            tag = Tags.MANAGE_UPTIME,
        )
    }

    SectionHeader(stringResource(R.string.manage_time_section_clock))
    val time = properties?.time
    val timeAt = received[PropertyIds.all.time]
    if (time != null && timeAt != null) {
        val epoch = time.epochSeconds?.toLong()
        if (epoch != null) {
            ReadingRow(
                stringResource(R.string.manage_time_device_time),
                formatting.monthDayYearTimeSeconds(Instant.ofEpochMilli(ValueFormats.deviceTimeMs(epoch, timeAt, now))),
                tag = Tags.MANAGE_TIME_DEVICE,
            )
            val drift = ValueFormats.driftSeconds(epoch, timeAt)
            if (ValueFormats.showsDrift(drift)) {
                val magnitude = ValueFormats.uptime(kotlin.math.abs(drift), locale)
                ReadingRow(
                    stringResource(R.string.manage_time_drift),
                    stringResource(if (drift > 0) R.string.manage_time_drift_ahead else R.string.manage_time_drift_behind, magnitude),
                    tag = Tags.MANAGE_TIME_DRIFT,
                )
            }
        } else {
            ReadingRow(stringResource(R.string.manage_time_device_time), stringResource(R.string.manage_time_not_set), tag = Tags.MANAGE_TIME_DEVICE)
        }
        ActionButton(stringResource(R.string.manage_time_set_from_phone), Tags.MANAGE_TIME_SET, enabled = !page.busy, onClick = onSetClock)
    } else {
        EmptyReading()
    }
    Freshness(page)

    SectionHeader(stringResource(R.string.manage_time_section_zone))
    val zone = draft?.tzRule
    if (zone != null && zone.known) {
        val problemText = problems[zone.propertyId]?.let { reasonText(it) }
        ReflowingRow(
            headlineContent = {
                Column {
                    Text(
                        stringResource(R.string.manage_time_zone),
                        color = if (problemText != null) MaterialTheme.colorScheme.error else Color.Unspecified,
                    )
                    problemText?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error) }
                }
            },
            supportingContent = { Text(EditorText.zoneRule(resources, zone.text, now / 1_000, locale)) },
            colors = ListItemDefaults.colors(containerColor = Color.Transparent),
            modifier = Modifier
                .clickable(role = Role.Button) { onOpenZones(zone.text) }
                .semantics(mergeDescendants = true) { problemText?.let { error(it) } }
                .testTag(Tags.MANAGE_TIME_ZONE),
        )
        if (zone.text != phoneRule) {
            ActionButton(stringResource(R.string.manage_time_use_phone_zone), Tags.MANAGE_TIME_USE_PHONE_ZONE) {
                edit { it.copy(tzRule = it.tzRule.copy(text = phoneRule)) }
            }
        }
    } else {
        NotReadRow(stringResource(R.string.manage_time_zone), Tags.MANAGE_TIME_ZONE)
    }
    ToggleRow(
        title = stringResource(R.string.manage_time_24h),
        field = draft?.time24h,
        problem = draft?.let { problems[it.time24h.propertyId] },
        tag = Tags.manageProperty(PropertyIds.all.time24h),
    ) { on -> edit { it.copy(time24h = it.time24h.copy(value = on)) } }
    if (page.view.card?.supportsGnss == true) {
        ToggleRow(
            title = stringResource(R.string.manage_time_trust),
            field = draft?.timeTrust,
            problem = draft?.let { problems[it.timeTrust.propertyId] },
            tag = Tags.manageProperty(PropertyIds.all.gnssTimeTrust),
        ) { on -> edit { it.copy(timeTrust = it.timeTrust.copy(value = on)) } }
    }
}
