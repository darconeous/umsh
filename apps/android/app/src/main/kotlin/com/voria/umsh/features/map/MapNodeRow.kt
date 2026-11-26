package com.voria.umsh.features.map

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.size
import androidx.compose.material3.Icon
import androidx.compose.material3.ListItem
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.voria.umsh.R
import com.voria.umsh.app.Tags
import com.voria.umsh.designsystem.LocalFixedColors
import com.voria.umsh.designsystem.LocalTimeFormatting
import com.voria.umsh.designsystem.PeerAvatar
import com.voria.umsh.designsystem.ageText
import com.voria.umsh.designsystem.selectionBackground
import com.voria.umsh.models.DisplayNames
import com.voria.umsh.models.MapNode
import java.time.Instant
import java.time.ZoneId

/**
 * One node in the map's list (`map.svg` 1–2): its avatar, its title with
 * the warning or broadcast mark, when it was heard, and how far it is from
 * the radio. A tap selects it on the map; a tap on the selected row opens
 * its page (a node known only by its hint has none).
 */
@Composable
fun MapNodeRow(
    node: MapNode,
    title: String,
    subtitle: String?,
    distance: String?,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val colors = MaterialTheme.colorScheme
    ListItem(
        headlineContent = {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(title, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f, fill = false))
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
        supportingContent = subtitle?.let { { Text(it, maxLines = 1, overflow = TextOverflow.Ellipsis) } },
        leadingContent = { PeerAvatar(node.hint, MapNodes.shape(node), favorite = node.isFavorite, describe = false) },
        trailingContent = distance?.let { { Text(it, style = MaterialTheme.typography.bodySmall) } },
        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
        modifier = modifier
            .selectionBackground(selected, Color.Transparent, colors.secondaryContainer, MaterialTheme.shapes.large)
            // What a double tap does: the first shows the node on the map, the next opens its page.
            .clickable(
                onClickLabel = when {
                    !selected -> stringResource(R.string.map_show_on_map)
                    node.peer != null -> stringResource(R.string.open_peer_page)
                    else -> null
                },
                onClick = onClick,
            )
            .semantics(mergeDescendants = true) { if (selected) this.selected = true }
            .testTag(Tags.mapRow(node.key)),
    )
}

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
