package com.voria.umsh.features.map

import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.size
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.CustomAccessibilityAction
import androidx.compose.ui.semantics.customActions
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.DpOffset
import androidx.compose.ui.unit.dp
import com.voria.umsh.R
import com.voria.umsh.app.Tags
import com.voria.umsh.designsystem.LocalFixedColors
import com.voria.umsh.designsystem.LocalTimeFormatting
import com.voria.umsh.designsystem.PeerAvatar
import com.voria.umsh.designsystem.ageText
import com.voria.umsh.designsystem.selectionBackground
import com.voria.umsh.designsystem.secondaryClick
import com.voria.umsh.models.DisplayNames
import com.voria.umsh.models.MapNode
import java.time.Instant
import java.time.ZoneId
import com.voria.umsh.designsystem.ReflowingRow
import com.voria.umsh.designsystem.reflowLines

/**
 * One node in the map's list (`map.svg` 1–2): its avatar, its title with
 * the warning or broadcast mark, when it was heard, and how far it is from
 * the radio. A tap selects it on the map; a tap on the selected row opens
 * its page (a node known only by its hint has none). A long press opens
 * its menu (`map.svg` 4): Details ([onDetails], null for a node known only
 * by its hint), Copy coordinates, and Open in maps app ([onOpenInMaps],
 * null when no app on the phone opens a place). TalkBack has the same
 * three as actions of the row.
 */
@OptIn(ExperimentalFoundationApi::class)
@Composable
fun MapNodeRow(
    node: MapNode,
    title: String,
    subtitle: String?,
    distance: String?,
    selected: Boolean,
    onClick: () -> Unit,
    onDetails: (() -> Unit)?,
    onCopyCoordinates: () -> Unit,
    onOpenInMaps: (() -> Unit)?,
    modifier: Modifier = Modifier,
) {
    val colors = MaterialTheme.colorScheme
    var menuOpen by remember { mutableStateOf(false) }
    val detailsLabel = stringResource(R.string.map_details)
    val copyLabel = stringResource(R.string.copy_coordinates)
    val openLabel = stringResource(R.string.map_open_in_maps)
    val actions = listOfNotNull(
        onDetails?.let { details -> CustomAccessibilityAction(detailsLabel) { details(); true } },
        CustomAccessibilityAction(copyLabel) { onCopyCoordinates(); true },
        onOpenInMaps?.let { open -> CustomAccessibilityAction(openLabel) { open(); true } },
    )
    Box(modifier) {
        ReflowingRow(
            headlineContent = {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(title, maxLines = reflowLines(1), overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f, fill = false))
                    when {
                        !node.isAttributable -> Icon(
                            painterResource(R.drawable.ic_warning),
                            contentDescription = stringResource(R.string.map_location_unverified),
                            tint = LocalFixedColors.current.caution,
                            modifier = Modifier.size(14.dp),
                        )
                        node.isReported -> Icon(
                            painterResource(R.drawable.ic_cell_tower),
                            contentDescription = stringResource(R.string.map_location_reported),
                            tint = colors.onSurfaceVariant,
                            modifier = Modifier.size(14.dp),
                        )
                    }
                }
            },
            supportingContent = subtitle?.let { { Text(it, maxLines = reflowLines(1), overflow = TextOverflow.Ellipsis) } },
            leadingContent = { PeerAvatar(node.hint, MapNodes.shape(node), favorite = node.isFavorite, describe = false) },
            trailingContent = distance?.let { { Text(it, style = MaterialTheme.typography.bodySmall) } },
            colors = ListItemDefaults.colors(containerColor = Color.Transparent),
            modifier = Modifier
                .selectionBackground(selected, Color.Transparent, colors.secondaryContainer, MaterialTheme.shapes.large)
                // What a double tap does: the first shows the node on the map, the next opens its page.
                .secondaryClick { menuOpen = true }
                .combinedClickable(
                    onClickLabel = when {
                        !selected -> stringResource(R.string.map_show_on_map)
                        node.peer != null -> stringResource(R.string.open_peer_page)
                        else -> null
                    },
                    onLongClickLabel = stringResource(R.string.peer_actions),
                    onLongClick = { menuOpen = true },
                    onClick = onClick,
                )
                .semantics(mergeDescendants = true) {
                    if (selected) this.selected = true
                    customActions = actions
                }
                .testTag(Tags.mapRow(node.key)),
        )
        DropdownMenu(
            expanded = menuOpen,
            onDismissRequest = { menuOpen = false },
            // Beside the finger rather than under the avatar (`map.svg` 4).
            offset = DpOffset(MENU_INSET, 0.dp),
            modifier = Modifier.testTag(Tags.MAP_ROW_MENU),
        ) {
            onDetails?.let { details ->
                MenuItem(detailsLabel, Tags.MAP_ROW_DETAILS) {
                    menuOpen = false
                    details()
                }
            }
            MenuItem(copyLabel, Tags.MAP_ROW_COPY) {
                menuOpen = false
                onCopyCoordinates()
            }
            onOpenInMaps?.let { open ->
                MenuItem(openLabel, Tags.MAP_ROW_OPEN_IN_MAPS) {
                    menuOpen = false
                    open()
                }
            }
        }
    }
}

@Composable
private fun MenuItem(text: String, tag: String, onClick: () -> Unit) {
    DropdownMenuItem(text = { Text(text) }, onClick = onClick, modifier = Modifier.testTag(tag))
}

/** How far in from the row's start the menu opens. */
private val MENU_INSET = 72.dp

/** A row's second line in words (iOS's whole format strings). */
@Composable
fun mapSubtitleText(node: MapNode, names: DisplayNames, now: Instant): String? =
    when (val subtitle = MapNodes.subtitle(node)) {
        null -> null
        is MapSubtitle.Reported -> {
            val reporter = names.peer(subtitle.reporter)
            subtitle.heardAtMs?.let { stringResource(R.string.map_subtitle_reported_heard, reporter, ageText(Instant.ofEpochMilli(it), now)) }
                ?: stringResource(R.string.map_subtitle_reported, reporter)
        }
        is MapSubtitle.Heard -> {
            val heard = ageText(Instant.ofEpochMilli(subtitle.heardAtMs), now)
            subtitle.locationFromMs?.let { stringResource(R.string.map_subtitle_heard_location, heard, locationAge(it, now)) }
                ?: stringResource(R.string.map_subtitle_heard, heard)
        }
    }

/** When a node placed itself: an age, or past a week a date ("Oct 30"), with the year when it differs. */
@Composable
private fun locationAge(atMs: Long, now: Instant): String {
    val at = Instant.ofEpochMilli(atMs)
    if (now.toEpochMilli() - atMs < MapNodes.LOCATION_AGE_AS_DATE_MS) return ageText(at, now)
    val format = LocalTimeFormatting.current
    val zone: ZoneId = format.zone
    return if (at.atZone(zone).year == now.atZone(zone).year) format.monthDay(at) else format.monthDayYear(at)
}
