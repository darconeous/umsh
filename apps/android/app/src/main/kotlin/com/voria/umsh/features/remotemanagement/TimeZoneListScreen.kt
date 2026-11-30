package com.voria.umsh.features.remotemanagement

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.voria.umsh.R
import com.voria.umsh.app.Tags
import com.voria.umsh.designsystem.DetailPane
import com.voria.umsh.designsystem.UmshScaffold
import com.voria.umsh.designsystem.UmshTopAppBar
import com.voria.umsh.designsystem.rememberListJoin
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import com.voria.umsh.designsystem.ReflowingRow

/**
 * Every zone this phone knows, for a device that belongs somewhere other
 * than where the phone is (iOS `RemoteTimeZonePicker`), searchable by zone
 * or city. Choosing one is an edit, applied with the rest of the Time page;
 * [rule] is the one the page holds, checked.
 */
@Composable
fun TimeZoneListScreen(rule: String, onBack: () -> Unit, onChosen: (String) -> Unit) {
    val locale = EditorText.locale()
    val join = rememberListJoin()
    val zones by produceState<List<DeviceTimeZone>?>(null, locale, join) {
        value = withContext(Dispatchers.Default) { TimeZoneList.all(locale, join = join) }
    }
    var query by rememberSaveable { mutableStateOf("") }
    // Beside a list, a card like every management page (D21).
    DetailPane {
        UmshScaffold(
            topBar = { UmshTopAppBar(stringResource(R.string.manage_time_zone), onBack = onBack) },
            modifier = Modifier.testTag(Tags.MANAGE_ZONES),
        ) { padding ->
            Box(Modifier.padding(padding).fillMaxSize(), contentAlignment = Alignment.TopCenter) {
                Column(Modifier.widthIn(max = 600.dp).fillMaxWidth()) {
                    OutlinedTextField(
                        value = query,
                        onValueChange = { query = it },
                        placeholder = { Text(stringResource(R.string.manage_time_zone_search)) },
                        leadingIcon = { Icon(painterResource(R.drawable.ic_search), contentDescription = null) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp).testTag(Tags.MANAGE_ZONE_SEARCH),
                    )
                    val all = zones
                    if (all == null) {
                        Box(Modifier.fillMaxWidth().padding(24.dp), contentAlignment = Alignment.Center) { CircularProgressIndicator() }
                        return@Column
                    }
                    val shown = if (query.isBlank()) all else all.filter { it.matches(query.trim(), locale) }
                    if (shown.isEmpty()) {
                        Text(
                            stringResource(R.string.manage_time_zone_none),
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(16.dp),
                        )
                    }
                    LazyColumn(Modifier.fillMaxSize()) {
                        itemsIndexed(shown, key = { _, zone -> "${zone.name}\n${zone.rule}" }) { index, zone ->
                            ZoneRow(zone, chosen = zone.rule == rule, tag = Tags.manageZone(index)) { onChosen(zone.rule) }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun ZoneRow(zone: DeviceTimeZone, chosen: Boolean, tag: String, onClick: () -> Unit) {
    val locale = EditorText.locale()
    ReflowingRow(
        headlineContent = { Text(zone.name) },
        supportingContent = zone.citiesText?.let { cities ->
            { Text(cities, maxLines = 1, overflow = TextOverflow.Ellipsis) }
        },
        trailingContent = {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    ValueFormats.utcOffset(zone.offsetMinutes, locale),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.weight(1f, fill = false),
                )
                Icon(
                    painterResource(R.drawable.ic_check),
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.padding(start = 8.dp).size(20.dp).alpha(if (chosen) 1f else 0f),
                )
            }
        },
        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
        modifier = Modifier
            .clickable(role = Role.Button, onClick = onClick)
            .semantics(mergeDescendants = true) { selected = chosen }
            .testTag(tag),
    )
}
