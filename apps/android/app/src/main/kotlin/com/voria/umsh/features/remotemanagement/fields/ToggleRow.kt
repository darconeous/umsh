package com.voria.umsh.features.remotemanagement.fields

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.error
import androidx.compose.ui.semantics.semantics
import com.voria.umsh.R
import com.voria.umsh.core.MobileDraftReviewRecord
import com.voria.umsh.core.MobileRefusal
import com.voria.umsh.core.MobileToggleField
import com.voria.umsh.designsystem.ValueRow
import com.voria.umsh.designsystem.reasonText
import com.voria.umsh.features.remotemanagement.ManagementText
import com.voria.umsh.services.mobilecore.ReasonText
import com.voria.umsh.designsystem.ReflowingRow
import com.voria.umsh.designsystem.RowTrailing

/**
 * What a page's rows say under them (iOS `RemoteRowProblems`): the value
 * the draft holds cannot be applied, or the device rejected the last one
 * sent. A problem with the draft comes first: it is about what is on
 * screen now.
 */
class RowProblems(private val refusals: Map<UInt, MobileRefusal>, private val review: MobileDraftReviewRecord?) {
    operator fun get(property: UInt): ReasonText? =
        review?.problems?.firstOrNull { it.propertyId == property }?.let { ManagementText.field(it.problem) }
            ?: refusals[property]?.let(ManagementText::refusalRow)
}

/**
 * A switch over a toggle field, editable only once the device has said
 * what it holds; before that, "Not read". A problem turns the title red
 * and is read out as the row's error. The switch carries no On/Off words.
 */
@Composable
fun ToggleRow(
    title: String,
    field: MobileToggleField?,
    problem: ReasonText?,
    tag: String,
    enabled: Boolean = true,
    onChange: (Boolean) -> Unit,
) {
    if (field == null || !field.known) {
        NotReadRow(title, tag)
        return
    }
    val problemText = problem?.let { reasonText(it) }
    ReflowingRow(
        headlineContent = {
            Column {
                Text(title, color = if (problemText != null) MaterialTheme.colorScheme.error else Color.Unspecified)
                problemText?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error) }
            }
        },
        trailing = RowTrailing.Control,
        trailingContent = { Switch(checked = field.value, onCheckedChange = null, enabled = enabled) },
        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
        modifier = Modifier
            .toggleable(value = field.value, enabled = enabled, role = Role.Switch, onValueChange = onChange)
            .semantics(mergeDescendants = true) { problemText?.let { error(it) } }
            .testTag(tag),
    )
}

/** A setting the device has not said anything about yet. */
@Composable
fun NotReadRow(title: String, tag: String? = null) = ValueRow(title, stringResource(R.string.manage_value_not_read), tag = tag)
