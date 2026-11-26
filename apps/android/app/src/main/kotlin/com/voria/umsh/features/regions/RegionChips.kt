package com.voria.umsh.features.regions

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.InputChip
import androidx.compose.material3.InputChipDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TextField
import androidx.compose.material3.TextFieldDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.disabled
import androidx.compose.ui.semantics.error
import androidx.compose.ui.semantics.onClick
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.testTag
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.unit.dp
import com.voria.umsh.R
import com.voria.umsh.app.Tags

/**
 * A routing-region list drawn as chips (§2.4): each chip names a region
 * and removes it when tapped (its close mark says so, and TalkBack reads
 * "Remove EUG"); the Add region field takes one more ([onAdd] answers
 * with the sentence for text it cannot take, which stays in the field);
 * and, where the editor offers one, Update based on location. Shared by
 * the Repeater page, MeshCore and device setup's form.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun RegionChips(
    regions: List<String>,
    label: (String) -> String,
    placeholder: String,
    onAdd: (String) -> String?,
    onRemove: (String) -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    onUpdate: (() -> Unit)? = null,
    updating: Boolean = false,
    tag: String = Tags.REGION_CHIPS,
) {
    var text by rememberSaveable { mutableStateOf("") }
    var problem by rememberSaveable { mutableStateOf<String?>(null) }
    val add = {
        if (text.isNotBlank()) {
            problem = onAdd(text)
            if (problem == null) text = ""
        }
    }
    Column(modifier.fillMaxWidth().testTag(tag)) {
        if (regions.isNotEmpty()) {
            FlowRow(
                Modifier.fillMaxWidth().padding(horizontal = 16.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                regions.forEachIndexed { index, region ->
                    val shown = label(region)
                    val remove = stringResource(R.string.manage_region_remove, shown)
                    InputChip(
                        selected = false,
                        enabled = enabled,
                        onClick = { onRemove(region) },
                        label = { Text(shown, style = chipText, fontWeight = FontWeight.Medium) },
                        trailingIcon = {
                            Icon(painterResource(R.drawable.ic_close), contentDescription = null, modifier = Modifier.size(InputChipDefaults.IconSize))
                        },
                        modifier = Modifier
                            .clearAndSetSemantics {
                                contentDescription = remove
                                role = Role.Button
                                testTag = Tags.regionChip(index)
                                if (enabled) onClick { onRemove(region); true } else disabled()
                            },
                    )
                }
            }
        }
        TextField(
            value = text,
            onValueChange = {
                text = it
                problem = null
            },
            enabled = enabled,
            label = { Text(stringResource(R.string.manage_region_add_field)) },
            placeholder = { Text(placeholder) },
            singleLine = true,
            isError = problem != null,
            supportingText = problem?.let { { Text(it) } },
            trailingIcon = {
                IconButton(onClick = add, enabled = enabled && text.isNotBlank(), modifier = Modifier.testTag(Tags.REGION_ADD)) {
                    Icon(painterResource(R.drawable.ic_add), contentDescription = stringResource(R.string.manage_region_add))
                }
            },
            keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.None, autoCorrectEnabled = false, imeAction = ImeAction.Done),
            keyboardActions = KeyboardActions(onDone = { add() }),
            colors = TextFieldDefaults.colors(
                focusedContainerColor = Color.Transparent,
                unfocusedContainerColor = Color.Transparent,
                disabledContainerColor = Color.Transparent,
                errorContainerColor = Color.Transparent,
            ),
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 4.dp)
                .semantics { problem?.let { error(it) } }
                .testTag(Tags.REGION_FIELD),
        )
        if (onUpdate != null) {
            Row(Modifier.fillMaxWidth().padding(horizontal = 4.dp), verticalAlignment = Alignment.CenterVertically) {
                TextButton(
                    onClick = onUpdate,
                    enabled = enabled && !updating,
                    colors = ButtonDefaults.textButtonColors(),
                    modifier = Modifier.testTag(Tags.REGION_UPDATE),
                ) {
                    Icon(painterResource(R.drawable.ic_location_search), contentDescription = null, modifier = Modifier.size(18.dp))
                    Text(stringResource(R.string.manage_repeater_update_location), modifier = Modifier.padding(start = 8.dp))
                }
                if (updating) CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp)
            }
        }
    }
}

/** Region text as the board sets it: a machine's spelling, left to right whatever the locale. */
private val chipText = TextStyle(fontFamily = FontFamily.Monospace, textDirection = TextDirection.Ltr)

/** A region's text style in the other rows that list them (the suggestion's). */
@Composable
internal fun regionTextStyle(): TextStyle = MaterialTheme.typography.bodyLarge.merge(chipText)
