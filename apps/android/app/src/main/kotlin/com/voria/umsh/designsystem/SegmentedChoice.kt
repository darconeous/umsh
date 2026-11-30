package com.voria.umsh.designsystem

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Constraints
import androidx.compose.ui.unit.dp
import com.voria.umsh.R

/** One option of a [SegmentedChoice]. */
class SegmentedOption(
    val label: String,
    val selected: Boolean,
    val tag: String? = null,
    val enabled: Boolean = true,
    val onClick: () -> Unit,
)

/**
 * Material's single-choice segmented buttons, or, when a label would wrap
 * in its share of the row (long words, large text), the same options
 * stacked one full-width option per line in the same order, the chosen
 * one checked (`large-text.svg` AQ-2, Forwarding). [modifier] places the
 * whole control and carries its name and tag.
 */
@Composable
fun SegmentedChoice(options: List<SegmentedOption>, modifier: Modifier = Modifier) {
    val measurer = rememberTextMeasurer()
    val style = MaterialTheme.typography.labelLarge
    BoxWithConstraints(modifier) {
        val density = LocalDensity.current
        // A segment's room for its label: its share, less Material's padding and the chosen one's check.
        val room = with(density) { (maxWidth / options.size - SEGMENT_CHROME).roundToPx() }.coerceAtLeast(0)
        val wraps = options.any {
            measurer.measure(it.label, style, maxLines = 1, softWrap = false, constraints = Constraints()).size.width > room
        }
        if (!wraps) {
            SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth()) {
                options.forEachIndexed { index, option ->
                    SegmentedButton(
                        selected = option.selected,
                        onClick = option.onClick,
                        enabled = option.enabled,
                        shape = SegmentedButtonDefaults.itemShape(index, options.size),
                        modifier = if (option.tag != null) Modifier.testTag(option.tag) else Modifier,
                    ) { Text(option.label, maxLines = 1) }
                }
            }
        } else {
            Stacked(options)
        }
    }
}

@Composable
private fun Stacked(options: List<SegmentedOption>) {
    val colors = MaterialTheme.colorScheme
    Surface(
        shape = MaterialTheme.shapes.medium,
        border = BorderStroke(1.dp, colors.outline),
        color = Color.Transparent,
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(Modifier.selectableGroup()) {
            options.forEachIndexed { index, option ->
                if (index > 0) HorizontalDivider(color = colors.outline)
                Row(
                    Modifier
                        .fillMaxWidth()
                        .heightIn(min = 48.dp)
                        .then(if (option.selected) Modifier.background(colors.secondaryContainer) else Modifier)
                        .selectable(option.selected, enabled = option.enabled, role = Role.RadioButton, onClick = option.onClick)
                        .alpha(if (option.enabled) 1f else DISABLED_ALPHA)
                        .padding(horizontal = 12.dp, vertical = 8.dp)
                        .then(if (option.tag != null) Modifier.testTag(option.tag) else Modifier),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    // The check's room on every line, so the labels stay centered on one axis.
                    Icon(
                        painterResource(R.drawable.ic_check),
                        contentDescription = null,
                        tint = colors.onSecondaryContainer,
                        modifier = Modifier.size(18.dp).alpha(if (option.selected) 1f else 0f),
                    )
                    Text(
                        option.label,
                        style = MaterialTheme.typography.labelLarge,
                        color = if (option.selected) colors.onSecondaryContainer else colors.onSurface,
                        textAlign = TextAlign.Center,
                        modifier = Modifier.weight(1f),
                    )
                    Spacer(Modifier.size(18.dp))
                }
            }
        }
    }
}

/** A segment's padding (12 dp each side), the chosen one's 18 dp check and its 8 dp gap, and the 1 dp border. */
private val SEGMENT_CHROME = 52.dp

private const val DISABLED_ALPHA = 0.38f
