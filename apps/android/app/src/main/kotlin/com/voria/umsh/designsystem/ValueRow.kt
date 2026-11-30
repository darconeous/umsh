package com.voria.umsh.designsystem

import androidx.compose.foundation.clickable
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.semantics

/**
 * A label, an optional line under it, and its value at the end: one node
 * for TalkBack. At large text the value moves under the label, at the
 * start ([ReflowingRow]).
 */
@Composable
fun ValueRow(
    label: String,
    supporting: String? = null,
    tag: String? = null,
    value: @Composable () -> Unit,
) {
    ReflowingRow(
        headlineContent = { Text(label) },
        supportingContent = supporting?.let { { Text(it) } },
        trailingContent = value,
        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
        modifier = Modifier.semantics(mergeDescendants = true) {}.let { if (tag != null) it.testTag(tag) else it },
    )
}

/**
 * A [ValueRow] whose value is plain text, in the secondary color; read as
 * [spoken] where the value carries a unit's symbol ("−67 dBm").
 */
@Composable
fun ValueRow(label: String, value: String, supporting: String? = null, tag: String? = null, spoken: String? = null) =
    ValueRow(label, supporting, tag) {
        Text(value, Modifier.readAs(spoken), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }

/** A Maintenance row: a verb in [color], which opens its confirmation or page. */
@Composable
fun ActionRow(label: String, color: Color, tag: String, enabled: Boolean = true, onClick: () -> Unit) {
    ReflowingRow(
        headlineContent = { Text(label, color = if (enabled) color else color.copy(alpha = ACTION_DISABLED_ALPHA)) },
        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
        modifier = Modifier.clickable(enabled = enabled, role = Role.Button, onClick = onClick).testTag(tag),
    )
}

/** Material's disabled content opacity. */
private const val ACTION_DISABLED_ALPHA = 0.38f
