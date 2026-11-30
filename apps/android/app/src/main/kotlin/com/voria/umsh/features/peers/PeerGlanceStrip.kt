package com.voria.umsh.features.peers

import androidx.annotation.StringRes
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.VerticalDivider
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.onClick
import androidx.compose.ui.semantics.role
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.voria.umsh.R
import com.voria.umsh.app.Tags
import com.voria.umsh.designsystem.ageSpokenText
import com.voria.umsh.designsystem.ageText
import com.voria.umsh.designsystem.Age
import com.voria.umsh.designsystem.RelativeTimes
import com.voria.umsh.designsystem.rowReflows
import com.voria.umsh.models.RouteState
import java.time.Instant

/**
 * The three facts people check about a node (`peer-page.svg` 1): when it
 * was last heard, how it is reached, and how far away it is and which way.
 * Unknown values show a dash, so the strip keeps its shape. Each cell is
 * one TalkBack node. Route opens the Route page ([onOpenRoute]). Where
 * rows reflow ([rowReflows]) it puts one fact per line, its label over its
 * value (`large-text.svg` AQ-9).
 */
@Composable
fun PeerGlanceStrip(
    heard: Instant?,
    now: Instant,
    route: RouteState,
    distance: PeerDistance?,
    onOpenRoute: (() -> Unit)?,
    modifier: Modifier = Modifier,
) {
    val unknown = stringResource(R.string.glance_unknown)
    val heardText = heard?.let {
        if (RelativeTimes.age(it, now) == Age.JustNow) stringResource(R.string.glance_just_now) else ageText(it, now)
    }
    val heardSpoken = heard?.let { ageSpokenText(it, now) }
    val routeText = RouteKindText.brief(route)?.resolve()
    val cells = buildList {
        add(GlanceCell(R.string.glance_heard, heardText ?: DASH, heardSpoken ?: unknown, Tags.PEER_GLANCE_HEARD))
        add(
            GlanceCell(
                R.string.glance_route,
                routeText ?: DASH,
                routeText ?: unknown,
                Tags.PEER_GLANCE_ROUTE,
                onClick = onOpenRoute,
                onClickLabel = stringResource(R.string.glance_open_route),
            ),
        )
        if (distance == null) {
            add(GlanceCell(R.string.glance_distance, DASH, unknown, Tags.PEER_GLANCE_DISTANCE))
        } else {
            val locale = LocalConfiguration.current.locales[0]
            val measured = PeerDistance.text(distance.meters, locale)
            val text = if (distance.isUpperBound) stringResource(R.string.distance_under, measured) else measured
            val spoken = stringResource(R.string.distance_spoken, text, stringResource(PeerDistance.compassPoint(distance.bearingDegrees)))
            add(
                GlanceCell(R.string.glance_distance, text, spoken, Tags.PEER_GLANCE_DISTANCE) {
                    // North-up: the arrow points along the bearing on a map, so it never mirrors.
                    Icon(
                        painterResource(R.drawable.ic_navigation),
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(14.dp).rotate(distance.bearingDegrees.toFloat()),
                    )
                },
            )
        }
    }
    Surface(
        color = MaterialTheme.colorScheme.surfaceContainerHigh,
        shape = MaterialTheme.shapes.large,
        modifier = modifier.fillMaxWidth().testTag(Tags.PEER_GLANCE),
    ) {
        BoxWithConstraints {
            if (rowReflows(maxWidth, LocalDensity.current.fontScale)) {
                Column(Modifier.fillMaxWidth()) {
                    cells.forEach { Cell(it, Modifier.fillMaxWidth(), lines = Int.MAX_VALUE) }
                }
            } else {
                Row(Modifier.height(IntrinsicSize.Min)) {
                    cells.forEachIndexed { index, cell ->
                        if (index > 0) Divider()
                        Cell(cell, Modifier.weight(1f), lines = 1)
                    }
                }
            }
        }
    }
}

/** One fact: its label, its value as shown and as spoken, and what a tap does. */
private class GlanceCell(
    @StringRes val title: Int,
    val value: String,
    val spoken: String,
    val tag: String,
    val onClick: (() -> Unit)? = null,
    val onClickLabel: String? = null,
    val trailing: (@Composable () -> Unit)? = null,
)

@Composable
private fun RowScope.Divider() {
    VerticalDivider(Modifier.fillMaxHeight().padding(vertical = 12.dp), color = MaterialTheme.colorScheme.outlineVariant)
}

@Composable
private fun Cell(cell: GlanceCell, modifier: Modifier, lines: Int) {
    val label = stringResource(cell.title)
    val description = stringResource(R.string.glance_spoken, label, cell.spoken)
    val onClick = cell.onClick
    Column(
        modifier
            .then(if (onClick != null) Modifier.clickable(onClickLabel = cell.onClickLabel, role = Role.Button, onClick = onClick) else Modifier)
            .padding(horizontal = 12.dp, vertical = 12.dp)
            // The tag first: what follows clearAndSetSemantics is cleared with the children.
            .testTag(cell.tag)
            .clearAndSetSemantics {
                contentDescription = description
                if (onClick != null) {
                    role = Role.Button
                    onClick(label = cell.onClickLabel) { onClick(); true }
                }
            },
        verticalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        Text(
            label,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            maxLines = lines,
            overflow = TextOverflow.Ellipsis,
        )
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(cell.value, style = MaterialTheme.typography.titleMedium, maxLines = lines, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f, fill = false))
            cell.trailing?.invoke()
        }
    }
}

private const val DASH = "—"
