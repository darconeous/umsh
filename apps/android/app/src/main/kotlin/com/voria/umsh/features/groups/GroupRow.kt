package com.voria.umsh.features.groups

import androidx.annotation.StringRes
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.Row
import androidx.compose.material3.Icon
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
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.voria.umsh.R
import com.voria.umsh.app.Tags
import com.voria.umsh.core.MobileWellKnownGroup
import com.voria.umsh.core.wellKnownGroup
import com.voria.umsh.designsystem.GroupBadge
import com.voria.umsh.designsystem.ConfirmDialog
import com.voria.umsh.designsystem.groupTitle
import com.voria.umsh.designsystem.wordAndIdentifierStringResource
import com.voria.umsh.designsystem.userIsolated
import com.voria.umsh.models.GroupKind
import com.voria.umsh.models.GroupSummary
import com.voria.umsh.designsystem.ReflowingRow
import com.voria.umsh.designsystem.reflowLines

/** A group's kind, under its name: Built-in, Public (joined by name) or Private. */
@StringRes
fun kindLabel(group: GroupSummary): Int = when (group.kind) {
    GroupKind.Builtin -> R.string.group_kind_builtin
    GroupKind.Public -> R.string.group_kind_public
    GroupKind.PrivateKey -> R.string.group_kind_private
}

/** "Private · 9c41": the kind, then the group hint. */
@Composable
fun kindAndIdentifier(group: GroupSummary): AnnotatedString =
    wordAndIdentifierStringResource(R.string.group_kind_hint, stringResource(kindLabel(group)), group.groupHintHex)

/**
 * One group (`groups.svg` 1, `new-group-chat.svg` 1): its badge,
 * title, kind and group hint, and the bell when it does not notify.
 * Merged for TalkBack; the caller adds the click.
 */
@Composable
fun GroupRowContent(group: GroupSummary, modifier: Modifier = Modifier) {
    ReflowingRow(
        headlineContent = {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(groupTitle(group), maxLines = reflowLines(1), overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f, fill = false))
                if (!group.notificationsEnabled) {
                    Icon(
                        painterResource(R.drawable.ic_notifications_off),
                        contentDescription = stringResource(R.string.row_muted),
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(start = 4.dp).size(16.dp).testTag(Tags.ROW_MUTED),
                    )
                }
            }
        },
        supportingContent = { Text(kindAndIdentifier(group), maxLines = reflowLines(1), overflow = TextOverflow.Ellipsis) },
        leadingContent = { GroupBadge(group, describe = false) },
        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
        modifier = modifier,
    )
}

/** How a group works, where the protocol decides it (`groups.svg` 11); none for other groups. */
@Composable
fun groupStatements(group: GroupSummary): List<String> = when (wellKnownGroup(group.canonicalName)?.group) {
    MobileWellKnownGroup.PUBLIC -> listOf(
        stringResource(R.string.group_public_identified),
        stringResource(R.string.group_public_multicast_only),
    )
    MobileWellKnownGroup.EMERGENCY -> listOf(
        stringResource(R.string.group_emergency_unencrypted),
        stringResource(R.string.group_emergency_signed),
        stringResource(R.string.group_emergency_priority),
    )
    null -> emptyList()
}

/**
 * Leave "Fire"? (`groups.svg` 12): a private group's key goes with it;
 * any other can be joined again by its name. Either way its messages go.
 */
@Composable
fun LeaveGroupDialog(group: GroupSummary, onConfirm: () -> Unit, onDismiss: () -> Unit) = ConfirmDialog(
    title = stringResource(R.string.leave_group_title, userIsolated(groupTitle(group))),
    body = stringResource(
        if (group.kind == GroupKind.PrivateKey) R.string.leave_group_private_body else R.string.leave_group_public_body,
    ),
    confirm = stringResource(R.string.leave_group),
    onConfirm = onConfirm,
    onDismiss = onDismiss,
)
