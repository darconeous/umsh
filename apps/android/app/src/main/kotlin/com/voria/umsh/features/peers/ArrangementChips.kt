package com.voria.umsh.features.peers

import androidx.annotation.StringRes
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material3.AssistChip
import androidx.compose.material3.AssistChipDefaults
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.FilterChip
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
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.onClick
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import com.voria.umsh.R
import com.voria.umsh.app.Tags

/**
 * The sort chip, which opens its menu (`peers-list.svg` 2), and the role
 * filters: one at a time, none shows all. Scrolls sideways when the
 * labels outgrow the screen. A node picker draws the same chips, with the
 * [sorts] it offers.
 */
@Composable
internal fun ArrangementChips(
    sort: PeerSort,
    sorts: List<PeerSort>,
    filter: PeerFilter?,
    onSort: (PeerSort) -> Unit,
    onFilter: (PeerFilter) -> Unit,
) {
    var menuOpen by remember { mutableStateOf(false) }
    Row(
        Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()).padding(horizontal = 16.dp),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Box {
            val change = stringResource(R.string.peers_sort_change)
            // An assist chip, drawn as the unselected filters beside it: it
            // opens a menu, so it is a button, never a checkbox left unchecked.
            val muted = MaterialTheme.colorScheme.onSurfaceVariant
            AssistChip(
                onClick = { menuOpen = true },
                label = { Text(stringResource(sort.label)) },
                leadingIcon = { Icon(painterResource(R.drawable.ic_sort), contentDescription = null, Modifier.size(18.dp)) },
                trailingIcon = { Icon(painterResource(R.drawable.ic_arrow_drop_down), contentDescription = null, Modifier.size(18.dp)) },
                colors = AssistChipDefaults.assistChipColors(
                    labelColor = muted,
                    leadingIconContentColor = muted,
                    trailingIconContentColor = muted,
                ),
                modifier = Modifier
                    .semantics {
                        onClick(label = change) {
                            menuOpen = true
                            true
                        }
                    }
                    .testTag(Tags.PEERS_SORT),
            )
            DropdownMenu(expanded = menuOpen, onDismissRequest = { menuOpen = false }) {
                sorts.forEach { option ->
                    DropdownMenuItem(
                        text = { Text(stringResource(option.label)) },
                        leadingIcon = {
                            if (option == sort) Icon(painterResource(R.drawable.ic_check), contentDescription = null) else Box(Modifier.size(24.dp))
                        },
                        onClick = {
                            menuOpen = false
                            onSort(option)
                        },
                        modifier = Modifier
                            .semantics { selected = option == sort }
                            .testTag(Tags.peersSortOption(option.name)),
                    )
                }
            }
        }
        PeerFilter.entries.forEach { option ->
            FilterChip(
                selected = option == filter,
                onClick = { onFilter(option) },
                label = { Text(stringResource(option.label)) },
                modifier = Modifier.testTag(Tags.peersFilter(option.name)),
            )
        }
    }
}

@get:StringRes
private val PeerSort.label: Int
    get() = when (this) {
        PeerSort.Alphabetical -> R.string.peers_sort_alphabetical
        PeerSort.RecentlyHeard -> R.string.peers_sort_recently_heard
        PeerSort.LatestMessage -> R.string.peers_sort_latest_message
    }

@get:StringRes
private val PeerFilter.label: Int
    get() = when (this) {
        PeerFilter.People -> R.string.peers_filter_people
        PeerFilter.Sensors -> R.string.peers_filter_sensors
        PeerFilter.Repeaters -> R.string.peers_filter_repeaters
    }
