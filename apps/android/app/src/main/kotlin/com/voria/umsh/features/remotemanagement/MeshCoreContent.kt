package com.voria.umsh.features.remotemanagement

import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.voria.umsh.R
import com.voria.umsh.app.Tags
import com.voria.umsh.core.MobileDraftDetails
import com.voria.umsh.core.MobileManagementDraft
import com.voria.umsh.core.MobileMeshCoreDraft
import com.voria.umsh.core.MobileRegionEntryProblem
import com.voria.umsh.core.UlcpManageCategory
import com.voria.umsh.core.draftAddMeshcoreRegion
import com.voria.umsh.designsystem.SectionHeader
import com.voria.umsh.designsystem.reasonText
import com.voria.umsh.features.regions.RegionChips
import com.voria.umsh.features.remotemanagement.fields.ChoiceItem
import com.voria.umsh.features.remotemanagement.fields.ChoiceRow
import com.voria.umsh.features.remotemanagement.fields.NotReadRow
import com.voria.umsh.features.remotemanagement.fields.ProblemLine
import com.voria.umsh.features.remotemanagement.fields.RowProblems
import com.voria.umsh.features.remotemanagement.fields.ToggleRow

/**
 * MeshCore (iOS `RemoteMeshCoreScreen`), from the Repeater page: whether
 * the device also forwards MeshCore traffic, how it treats the regions
 * that traffic carries, and the MeshCore region names it forwards for,
 * kept as typed. Part of the device's Repeater category; its own page
 * because it is secondary to everything Repeater sets.
 */
@Composable
internal fun ColumnScope.MeshCoreContent(page: CategoryPage, onEdit: ((MobileManagementDraft) -> MobileManagementDraft) -> Unit) {
    val draft = (page.draft as? MobileManagementDraft.MeshCore)?.draft
    val problems = RowProblems(page.view.writeRefusals[UlcpManageCategory.REPEATER].orEmpty(), page.review)
    val resources = LocalResources.current
    val edit: ((MobileMeshCoreDraft) -> MobileMeshCoreDraft) -> Unit = { change ->
        onEdit { current -> (current as? MobileManagementDraft.MeshCore)?.let { MobileManagementDraft.MeshCore(change(it.draft)) } ?: current }
    }
    if (draft == null) {
        EmptyReading()
        Freshness(page)
        return
    }
    val details = page.review?.details as? MobileDraftDetails.MeshCore
    // Turning it off stays possible whatever the key.
    ToggleRow(
        title = stringResource(R.string.manage_meshcore_forward),
        field = draft.enabled,
        problem = problems[draft.enabled.propertyId],
        tag = Tags.manageProperty(draft.enabled.propertyId),
        enabled = details?.toggleLocked != true,
    ) { on -> edit { it.copy(enabled = it.enabled.copy(value = on)) } }
    ChoiceRow(
        title = stringResource(R.string.manage_meshcore_policy),
        field = draft.policy,
        items = POLICIES.map { (value, label) -> ChoiceItem(value, resources.getString(label)) },
        problem = problems[draft.policy.propertyId],
    ) { value -> edit { it.copy(policy = it.policy.copy(value = value)) } }
    if (details?.identityAllowed == false) {
        Text(
            stringResource(R.string.manage_meshcore_identity),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp).testTag(Tags.MANAGE_MESHCORE_IDENTITY),
        )
    }
    Freshness(page)

    SectionHeader(stringResource(R.string.manage_meshcore_regions))
    val regions = draft.regions
    if (regions.known) {
        val invalid = stringResource(R.string.manage_meshcore_region_invalid)
        RegionChips(
            regions = regions.value,
            // A MeshCore region is a name, kept as typed.
            label = { it },
            placeholder = stringResource(R.string.manage_meshcore_region_placeholder),
            onAdd = { text ->
                try {
                    draftAddMeshcoreRegion(draft, text)
                    edit { current -> runCatching { draftAddMeshcoreRegion(current, text) }.getOrDefault(current) }
                    null
                } catch (_: MobileRegionEntryProblem.Invalid) {
                    invalid
                } catch (_: MobileRegionEntryProblem.AlreadyListed) {
                    null
                }
            },
            onRemove = { region -> edit { it.copy(regions = it.regions.copy(value = it.regions.value - region)) } },
        )
        problems[regions.propertyId]?.let { ProblemLine(reasonText(it), Tags.MANAGE_REPEATER_REGIONS_PROBLEM) }
    } else {
        NotReadRow(stringResource(R.string.manage_meshcore_regions), Tags.manageProperty(regions.propertyId))
    }
}

/** `PROP_MESHCORE_REGION_POLICY`'s values. */
private val POLICIES = listOf(
    0L to R.string.manage_meshcore_policy_open,
    MESHCORE_SCOPED.toLong() to R.string.manage_meshcore_policy_scoped,
    MESHCORE_IGNORE.toLong() to R.string.manage_meshcore_policy_ignore,
)
