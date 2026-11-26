package com.voria.umsh.features.map

import androidx.annotation.StringRes
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material3.Checkbox
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.AssistChip
import androidx.compose.material3.AssistChipDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.toggleableState
import androidx.compose.ui.state.ToggleableState
import androidx.compose.ui.unit.dp
import com.voria.umsh.R
import com.voria.umsh.app.Tags
import com.voria.umsh.designsystem.capabilityLabelRes
import com.voria.umsh.models.Capabilities

/**
 * iOS's filter menu as three chips over the map (`map.svg` 3), as on
 * Peers: Show, Heard and Capabilities. Each chip's label is its current
 * value, and a changed chip is filled. The Capabilities menu takes several
 * and stays open while toggling, with Clear filters at its foot while
 * anything is filtered.
 */
@Composable
fun MapChips(
    filters: MapFilters,
    onTier: (MapTier) -> Unit,
    onRecency: (MapRecency) -> Unit,
    onToggleCapability: (Int) -> Unit,
    onAnyCapability: () -> Unit,
    onClearFilters: () -> Unit,
    modifier: Modifier = Modifier,
) {
    Row(
        modifier.fillMaxWidth().horizontalScroll(rememberScrollState()).padding(horizontal = 16.dp, vertical = 8.dp),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        MenuChip(
            label = stringResource(filters.tier.label),
            name = R.string.map_chip_show,
            changed = filters.tier != MapTier.All,
            tag = Tags.MAP_CHIP_SHOW,
        ) { close ->
            MapTier.entries.forEach { tier ->
                Choice(stringResource(tier.label), tier == filters.tier, Tags.mapShowOption(tier.name)) {
                    close()
                    onTier(tier)
                }
            }
        }
        MenuChip(
            label = stringResource(filters.recency.label),
            name = R.string.map_chip_heard,
            changed = filters.recency != MapRecency.STANDARD,
            tag = Tags.MAP_CHIP_HEARD,
        ) { close ->
            MapRecency.entries.forEach { recency ->
                Choice(stringResource(recency.label), recency == filters.recency, Tags.mapHeardOption(recency.name)) {
                    close()
                    onRecency(recency)
                }
            }
        }
        val chosen = Capabilities.NAMED.filter { filters.capabilities and it != 0 }
        MenuChip(
            label = when (chosen.size) {
                0 -> stringResource(R.string.map_capabilities)
                1 -> stringResource(capabilityLabelRes(chosen.single())!!)
                else -> pluralStringResource(R.plurals.map_capabilities_count, chosen.size, chosen.size)
            },
            name = R.string.map_chip_capabilities,
            // "Capabilities, Any capability", not the label twice.
            spoken = if (chosen.isEmpty()) stringResource(R.string.map_capabilities_any) else null,
            changed = chosen.isNotEmpty(),
            tag = Tags.MAP_CHIP_CAPABILITIES,
        ) { close ->
            // Stays open while toggling: a filter built up a piece at a time.
            Toggle(stringResource(R.string.map_capabilities_any), filters.capabilities == 0, Tags.MAP_CAPABILITY_ANY, onAnyCapability)
            Capabilities.NAMED.forEach { capability ->
                Toggle(
                    stringResource(capabilityLabelRes(capability)!!),
                    filters.capabilities and capability != 0,
                    Tags.mapCapabilityOption(capability),
                ) { onToggleCapability(capability) }
            }
            if (filters.isFiltered) {
                HorizontalDivider()
                DropdownMenuItem(
                    text = { Text(stringResource(R.string.map_clear_filters)) },
                    onClick = {
                        close()
                        onClearFilters()
                    },
                    modifier = Modifier.testTag(Tags.MAP_CLEAR_FILTERS),
                )
            }
        }
    }
}

/** A chip that opens its menu; TalkBack reads "Show, All nodes". */
@Composable
private fun MenuChip(
    label: String,
    @StringRes name: Int,
    changed: Boolean,
    tag: String,
    /** What TalkBack reads as the value, when not the label. */
    spoken: String? = null,
    menu: @Composable (close: () -> Unit) -> Unit,
) {
    var open by remember { mutableStateOf(false) }
    val described = stringResource(name, spoken ?: label)
    Box {
        val colors = MaterialTheme.colorScheme
        // A button that opens a menu (as Peers' sort chip), filled when changed.
        AssistChip(
            onClick = { open = true },
            label = { Text(label, Modifier.clearAndSetSemantics {}) },
            trailingIcon = { Icon(painterResource(R.drawable.ic_arrow_drop_down), contentDescription = null, Modifier.size(18.dp)) },
            colors = if (changed) {
                AssistChipDefaults.assistChipColors(
                    containerColor = colors.secondaryContainer,
                    labelColor = colors.onSecondaryContainer,
                    trailingIconContentColor = colors.onSecondaryContainer,
                )
            } else {
                AssistChipDefaults.assistChipColors(
                    containerColor = colors.surface,
                    labelColor = colors.onSurfaceVariant,
                    trailingIconContentColor = colors.onSurfaceVariant,
                )
            },
            border = if (changed) null else AssistChipDefaults.assistChipBorder(enabled = true),
            modifier = Modifier
                .semantics {
                    contentDescription = described
                    selected = changed
                }
                .testTag(tag),
        )
        DropdownMenu(expanded = open, onDismissRequest = { open = false }, modifier = Modifier.testTag(Tags.MAP_CHIP_MENU)) {
            menu { open = false }
        }
    }
}

@Composable
private fun Choice(text: String, chosen: Boolean, tag: String, onClick: () -> Unit) {
    DropdownMenuItem(
        text = { Text(text) },
        leadingIcon = {
            if (chosen) Icon(painterResource(R.drawable.ic_check), contentDescription = null) else Box(Modifier.size(24.dp))
        },
        onClick = onClick,
        modifier = Modifier.semantics { selected = chosen }.testTag(tag),
    )
}

@Composable
private fun Toggle(text: String, on: Boolean, tag: String, onClick: () -> Unit) {
    DropdownMenuItem(
        text = { Text(text) },
        leadingIcon = { Checkbox(checked = on, onCheckedChange = null) },
        onClick = onClick,
        modifier = Modifier
            .semantics {
                role = Role.Checkbox
                toggleableState = ToggleableState(on)
            }
            .testTag(tag),
    )
}

@get:StringRes
val MapTier.label: Int
    get() = when (this) {
        MapTier.All -> R.string.map_show_all
        MapTier.Saved -> R.string.map_show_saved
        MapTier.Favorites -> R.string.map_show_favorites
    }

@get:StringRes
val MapRecency.label: Int
    get() = when (this) {
        MapRecency.Hour -> R.string.map_heard_hour
        MapRecency.Day -> R.string.map_heard_day
        MapRecency.Week -> R.string.map_heard_week
        MapRecency.AnyTime -> R.string.map_heard_any
    }
