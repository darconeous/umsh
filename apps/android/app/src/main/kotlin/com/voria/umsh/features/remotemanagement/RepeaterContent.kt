package com.voria.umsh.features.remotemanagement

import androidx.annotation.StringRes
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Icon
import androidx.compose.material3.ListItem
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import com.voria.umsh.R
import com.voria.umsh.app.Tags
import com.voria.umsh.core.MobileDraftDetails
import com.voria.umsh.core.MobileManagementDraft
import com.voria.umsh.core.MobileRegionEntryProblem
import com.voria.umsh.core.MobileRepeaterDraft
import com.voria.umsh.core.MobileTextField
import com.voria.umsh.core.UlcpManageCategory
import com.voria.umsh.core.draftAddRepeaterRegion
import com.voria.umsh.core.regionCodeFromString
import com.voria.umsh.designsystem.SectionHeader
import com.voria.umsh.designsystem.reasonText
import com.voria.umsh.features.peers.regionText
import com.voria.umsh.features.regions.RegionChips
import com.voria.umsh.features.remotemanagement.fields.MenuRow
import com.voria.umsh.features.remotemanagement.fields.NotReadRow
import com.voria.umsh.features.remotemanagement.fields.OptionalIntegerRow
import com.voria.umsh.features.remotemanagement.fields.PairEndPadding
import com.voria.umsh.features.remotemanagement.fields.PairStartPadding
import com.voria.umsh.features.remotemanagement.fields.ProblemLine
import com.voria.umsh.features.remotemanagement.fields.RowProblems
import java.text.NumberFormat

/** What the Repeater page reaches beyond its own fields. */
class RepeaterActions(
    /** Update based on location; null while the region database is not open, when it is not offered. */
    val onUpdate: (() -> Unit)?,
    /** Identity and GNSS are being read for it. */
    val updating: Boolean,
    val onOpenMeshCore: () -> Unit,
)

/**
 * Repeater (`manage-device.svg` 7; iOS `RemoteRepeaterEditor`): whether
 * the device forwards for others, the flood regions it forwards for as
 * chips (`RegionChips`), the tag it gives floods that carry none, the
 * thresholds below which it forwards nothing, and, where the device also
 * forwards MeshCore, the row to that page. Nothing is written until Apply.
 */
@Composable
internal fun ColumnScope.RepeaterContent(
    page: CategoryPage,
    actions: RepeaterActions,
    onEdit: ((MobileManagementDraft) -> MobileManagementDraft) -> Unit,
) {
    val draft = (page.draft as? MobileManagementDraft.Repeater)?.draft
    val problems = RowProblems(page.view.writeRefusals[UlcpManageCategory.REPEATER].orEmpty(), page.review)
    val properties = page.reading?.properties
    val edit: ((MobileRepeaterDraft) -> MobileRepeaterDraft) -> Unit = { change ->
        onEdit { current -> (current as? MobileManagementDraft.Repeater)?.let { MobileManagementDraft.Repeater(change(it.draft)) } ?: current }
    }
    if (draft == null) {
        EmptyReading()
        Freshness(page)
        return
    }

    SectionHeader(stringResource(R.string.manage_repeater_forwarding))
    ModeChoice(draft, problems[draft.mode.propertyId]) { mode -> edit { it.copy(mode = it.mode.copy(value = mode)) } }
    val state = properties?.repeaterState
    if (draft.mode.reported == MODE_ADAPTIVE && state != null) {
        ReadingRow(stringResource(R.string.manage_repeater_now), stateText(state.toInt()), tag = Tags.MANAGE_REPEATER_NOW)
    }
    Freshness(page)

    SectionHeader(stringResource(R.string.manage_repeater_flood_regions))
    val regions = draft.regions
    if (regions.known) {
        val invalid = stringResource(R.string.manage_repeater_region_invalid)
        RegionChips(
            regions = regions.value,
            label = ::regionText,
            placeholder = stringResource(R.string.manage_repeater_region_placeholder),
            onAdd = { text ->
                try {
                    draftAddRepeaterRegion(draft, text)
                    edit { current -> runCatching { draftAddRepeaterRegion(current, text) }.getOrDefault(current) }
                    null
                } catch (_: MobileRegionEntryProblem.Invalid) {
                    invalid
                } catch (_: MobileRegionEntryProblem.AlreadyListed) {
                    null
                }
            },
            onRemove = { region -> edit { it.copy(regions = it.regions.copy(value = it.regions.value - region)) } },
            onUpdate = actions.onUpdate,
            updating = actions.updating,
        )
        problems[regions.propertyId]?.let { ProblemLine(reasonText(it), Tags.MANAGE_REPEATER_REGIONS_PROBLEM) }
        if (regions.value.isEmpty()) Footnote(stringResource(R.string.manage_repeater_regions_empty), Tags.MANAGE_REPEATER_EMPTY)
    } else {
        NotReadRow(stringResource(R.string.manage_repeater_flood_regions), Tags.manageProperty(regions.propertyId))
    }

    TagChoice(draft, page, problems) { text -> edit { it.copy(defaultRegion = it.defaultRegion.copy(text = text)) } }

    SectionHeader(stringResource(R.string.manage_repeater_thresholds))
    Row(Modifier.fillMaxWidth()) {
        Box(Modifier.weight(1f)) {
            OptionalIntegerRow(
                title = stringResource(R.string.manage_repeater_min_rssi),
                unit = stringResource(R.string.manage_unit_dbm),
                field = draft.minRssi,
                problem = problems[draft.minRssi.propertyId],
                signed = true,
                padding = PairStartPadding,
            ) { value -> edit { it.copy(minRssi = it.minRssi.copy(value = value)) } }
        }
        Box(Modifier.weight(1f)) {
            OptionalIntegerRow(
                title = stringResource(R.string.manage_repeater_min_snr),
                unit = stringResource(R.string.manage_unit_db),
                field = draft.minSnr,
                problem = problems[draft.minSnr.propertyId],
                signed = true,
                padding = PairEndPadding,
            ) { value -> edit { it.copy(minSnr = it.minSnr.copy(value = value)) } }
        }
    }

    if (page.view.card?.supportsMeshcoreForwarder == true) {
        ListItem(
            headlineContent = { Text(stringResource(R.string.manage_meshcore_title)) },
            supportingContent = { Text(stringResource(meshCoreSummary(properties?.meshcoreForwardingEnabled, properties?.meshcoreRegionPolicy?.toInt()))) },
            trailingContent = { Icon(painterResource(R.drawable.ic_chevron_right), contentDescription = null) },
            colors = ListItemDefaults.colors(containerColor = Color.Transparent),
            modifier = Modifier
                .clickable(role = Role.Button, onClick = actions.onOpenMeshCore)
                .semantics(mergeDescendants = true) {}
                .testTag(Tags.MANAGE_MESHCORE_ROW),
        )
    }
}

/** Forwarding as a segmented button (board 7): Off, Adaptive, On, named "Forward for others". */
@Composable
internal fun ModeChoice(
    draft: MobileRepeaterDraft,
    problem: com.voria.umsh.services.mobilecore.ReasonText?,
    enabled: Boolean = true,
    onChoose: (Long) -> Unit,
) {
    val mode = draft.mode
    if (!mode.known) {
        NotReadRow(stringResource(R.string.manage_repeater_forward_for_others), Tags.MANAGE_REPEATER_MODE)
        return
    }
    val name = stringResource(R.string.manage_repeater_forward_for_others)
    SingleChoiceSegmentedButtonRow(
        Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 8.dp)
            .semantics { contentDescription = name }
            .testTag(Tags.MANAGE_REPEATER_MODE),
    ) {
        MODES.forEachIndexed { index, (value, label) ->
            SegmentedButton(
                selected = mode.value == value,
                onClick = { onChoose(value) },
                enabled = enabled,
                shape = SegmentedButtonDefaults.itemShape(index, MODES.size),
                modifier = Modifier.testTag(Tags.manageRepeaterMode(value.toInt())),
            ) { Text(stringResource(label)) }
        }
    }
    problem?.let { ProblemLine(reasonText(it), Tags.MANAGE_REPEATER_MODE_PROBLEM) }
}

/**
 * Tag untagged floods: Leave untagged, then the regions the core offers
 * (those listed that tag with a code, and the one the device tags with
 * whether or not it is still listed).
 */
@Composable
private fun TagChoice(draft: MobileRepeaterDraft, page: CategoryPage, problems: RowProblems, onChoose: (String) -> Unit) {
    val field = draft.defaultRegion
    val title = stringResource(R.string.manage_repeater_tag)
    if (!field.known) {
        NotReadRow(title, Tags.MANAGE_REPEATER_TAG)
        return
    }
    val taggable = (page.review?.details as? MobileDraftDetails.Repeater)?.taggableRegions.orEmpty()
    TagMenu(field, taggable, problems[field.propertyId], onChoose = onChoose)
}

/** Tag untagged floods' menu over [taggable] (the core's), Leave untagged first. Device setup's form shares it. */
@Composable
internal fun TagMenu(
    field: MobileTextField,
    taggable: List<String>,
    problem: com.voria.umsh.services.mobilecore.ReasonText?,
    enabled: Boolean = true,
    onChoose: (String) -> Unit,
) {
    val title = stringResource(R.string.manage_repeater_tag)
    val choices = listOf("") + taggable
    val code = codeOf(field.text)
    val current = when {
        field.text.isBlank() -> 0
        else -> choices.indexOf(field.text).takeIf { it > 0 } ?: choices.indexOfFirst { it.isNotEmpty() && codeOf(it)?.contentEquals(code) == true }
    }
    val untagged = stringResource(R.string.manage_repeater_leave_untagged)
    val labels = choices.map { if (it.isEmpty()) untagged else regionText(it) }
    MenuRow(
        title = title,
        current = labels.getOrNull(current) ?: regionText(field.text),
        choices = labels.mapIndexed { index, label -> label to (index == current) },
        problem = problem,
        subtitle = null,
        tag = Tags.MANAGE_REPEATER_TAG,
        enabled = enabled,
    ) { index -> onChoose(choices[index]) }
}

@Composable
private fun Footnote(text: String, tag: String) {
    Text(
        text,
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp).testTag(tag),
    )
}

/** What `PROP_MAC_REPEATER_STATE` says an adaptive forwarder is doing (iOS `stateText`). */
@Composable
private fun stateText(state: Int): String = when (state) {
    STATE_OFF -> stringResource(R.string.manage_repeater_mode_off)
    STATE_FORWARDING -> stringResource(R.string.manage_repeater_state_forwarding)
    STATE_STANDBY -> stringResource(R.string.manage_repeater_state_standby)
    STATE_ENGAGED -> stringResource(R.string.manage_repeater_state_engaged)
    STATE_WITHHELD -> stringResource(R.string.manage_repeater_state_withheld)
    else -> NumberFormat.getIntegerInstance(EditorText.locale()).format(state)
}

/** The MeshCore row's summary, from what the device reported (board 7: "Forwarded · open regions"). */
@StringRes
internal fun meshCoreSummary(enabled: Boolean?, policy: Int?): Int = when {
    enabled == null -> R.string.manage_value_not_read
    !enabled -> R.string.manage_meshcore_summary_off
    policy == MESHCORE_SCOPED -> R.string.manage_meshcore_summary_scoped
    policy == MESHCORE_IGNORE -> R.string.manage_meshcore_summary_ignore
    else -> R.string.manage_meshcore_summary_open
}

private fun codeOf(region: String): ByteArray? = runCatching { regionCodeFromString(region) }.getOrNull()

/** `PROP_MAC_REPEATER_MODE`'s values, in the board's order. */
private val MODES = listOf(
    0L to R.string.manage_repeater_mode_off,
    MODE_ADAPTIVE to R.string.manage_repeater_mode_adaptive,
    1L to R.string.manage_repeater_mode_on,
)

private const val MODE_ADAPTIVE = 2L
private const val STATE_OFF = 0
private const val STATE_FORWARDING = 1
private const val STATE_STANDBY = 2
private const val STATE_ENGAGED = 3
private const val STATE_WITHHELD = 4
internal const val MESHCORE_SCOPED = 1
internal const val MESHCORE_IGNORE = 2
