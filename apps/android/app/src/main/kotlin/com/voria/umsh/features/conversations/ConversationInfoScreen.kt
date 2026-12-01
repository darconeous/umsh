package com.voria.umsh.features.conversations

import android.icu.text.NumberFormat
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.voria.umsh.R
import com.voria.umsh.app.Tags
import com.voria.umsh.app.runtimeViewModel
import com.voria.umsh.core.MobileWellKnownGroup
import com.voria.umsh.core.wellKnownGroup
import com.voria.umsh.designsystem.AvatarSize
import com.voria.umsh.designsystem.GroupBadge
import com.voria.umsh.designsystem.ClearMessagesRow
import com.voria.umsh.designsystem.ConfirmDialog
import com.voria.umsh.designsystem.DetailPane
import com.voria.umsh.designsystem.FailureDialog
import com.voria.umsh.designsystem.IdentifierText
import com.voria.umsh.designsystem.SectionHeader
import com.voria.umsh.designsystem.UmshScaffold
import com.voria.umsh.designsystem.UmshTopAppBar
import com.voria.umsh.designsystem.groupTitle
import com.voria.umsh.features.groups.groupStatements
import com.voria.umsh.features.groups.kindLabel
import com.voria.umsh.models.GroupSummary
import com.voria.umsh.designsystem.ReflowingRow
import com.voria.umsh.designsystem.RowTrailing

/**
 * A group conversation's page (`conversation-info.svg` 1, 2 and 5), from
 * its thread's title: the group itself (its page holds the alias,
 * sharing and leaving), Notifications, and on `EMERGENCY` Test messages;
 * the group hint and message count; Clear all messages;
 * and, for Public and EMERGENCY, how the group works. The boards'
 * Routing section is gated on several regions per group (D6) and is not
 * drawn. The shell closes the page once the conversation is gone.
 */
@Composable
fun ConversationInfoScreen(
    address: String,
    onBack: () -> Unit,
    /** The header: the group's page, on this stack. */
    onOpenGroup: (String) -> Unit,
) {
    val viewModel = runtimeViewModel { ConversationInfoViewModel(it, address) }
    val conversation by viewModel.conversation.collectAsStateWithLifecycle()
    val messageCount by viewModel.messageCount.collectAsStateWithLifecycle()
    val pendingNotifications by viewModel.pendingNotifications.collectAsStateWithLifecycle()
    val testMessages by viewModel.testMessageAlerts.collectAsStateWithLifecycle()
    val failure by viewModel.failure.collectAsStateWithLifecycle()
    // Kept across process death; sends nothing when restored.
    var clearing by rememberSaveable { mutableStateOf(false) }

    val shown = conversation
    DetailPane {
        UmshScaffold(
            topBar = { UmshTopAppBar(title = shown?.let { groupTitle(it.group) }.orEmpty(), onBack = onBack) },
            modifier = Modifier.testTag(Tags.CONVERSATION_INFO),
        ) { padding ->
            if (shown == null) {
                Box(Modifier.padding(padding).fillMaxSize(), contentAlignment = Alignment.Center) { CircularProgressIndicator() }
                return@UmshScaffold
            }
            val group = shown.group
            Box(Modifier.padding(padding).fillMaxWidth(), contentAlignment = Alignment.TopCenter) {
                Column(Modifier.widthIn(max = 600.dp).fillMaxWidth().verticalScroll(rememberScrollState()).padding(bottom = 24.dp)) {
                    GroupHeader(group) { onOpenGroup(group.id) }
                    SwitchRow(
                        R.string.peer_section_notifications,
                        R.string.conversation_info_notifications_footer,
                        pendingNotifications ?: group.notificationsEnabled,
                        Tags.CONVERSATION_INFO_NOTIFICATIONS,
                        viewModel::setNotifications,
                    )
                    val emergency = wellKnownGroup(group.canonicalName)?.group == MobileWellKnownGroup.EMERGENCY
                    if (emergency) {
                        SwitchRow(
                            R.string.conversation_info_test_messages,
                            R.string.conversation_info_test_messages_footer,
                            testMessages == true,
                            Tags.CONVERSATION_INFO_TEST_MESSAGES,
                            viewModel::setTestMessageAlerts,
                        )
                    }
                    SectionHeader(stringResource(R.string.conversation_info_section_conversation))
                    ValueItem(R.string.group_hint, Tags.CONVERSATION_INFO_HINT) {
                        IdentifierText(group.groupHintHex, style = valueIdentifierStyle(), color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    ValueItem(R.string.conversation_info_messages, Tags.CONVERSATION_INFO_MESSAGES) {
                        // Blank until counted.
                        messageCount?.let { Text(integerText(it), style = MaterialTheme.typography.bodyLarge, color = MaterialTheme.colorScheme.onSurfaceVariant) }
                    }
                    ClearMessagesRow(messageCount, withIcon = true, tag = Tags.CONVERSATION_INFO_CLEAR) { clearing = true }
                    val statements = groupStatements(group)
                    if (statements.isNotEmpty()) {
                        SectionHeader(stringResource(R.string.group_how_it_works), Modifier.padding(top = 8.dp))
                        Column(Modifier.testTag(Tags.CONVERSATION_INFO_STATEMENTS)) {
                            statements.forEach { statement ->
                                Text(
                                    statement,
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 6.dp),
                                )
                            }
                        }
                    }
                }
            }
        }
    }

    val count = messageCount
    if (clearing && count != null) {
        if (count <= 0L) {
            // Restored over a conversation already empty: nothing to ask about.
            LaunchedEffect(Unit) { clearing = false }
        } else {
            val shownCount = count.coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
            ConfirmDialog(
                title = stringResource(R.string.clear_messages_title),
                body = stringResource(R.string.clear_group_messages_body),
                confirm = pluralStringResource(R.plurals.clear_messages_confirm, shownCount, shownCount),
                onConfirm = {
                    clearing = false
                    viewModel.clearMessages()
                },
                onDismiss = { clearing = false },
            )
        }
    }
    failure?.let { shownFailure ->
        val title = when (shownFailure) {
            is ConversationInfoFailure.NotChanged -> R.string.conversation_info_not_changed_title
            is ConversationInfoFailure.NotCleared -> R.string.messages_not_cleared_title
        }
        FailureDialog(stringResource(title), stringResource(R.string.peer_failure_body), shownFailure.error, viewModel::dismissFailure)
    }
}

/** The group itself: its badge, title and kind, leading to its page; one line under it says what is there. */
@Composable
private fun GroupHeader(group: GroupSummary, onOpen: () -> Unit) {
    Column(
        Modifier
            .fillMaxWidth()
            .clickable(role = Role.Button, onClickLabel = stringResource(R.string.conversation_info_open_group), onClick = onOpen)
            .padding(bottom = 8.dp)
            .semantics(mergeDescendants = true) {}
            .testTag(Tags.CONVERSATION_INFO_GROUP),
    ) {
        // A plain row, not a ListItem: a ListItem merges its own texts apart from this one node.
        Row(
            Modifier.fillMaxWidth().padding(start = 16.dp, end = 16.dp, top = 12.dp, bottom = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            GroupBadge(group, size = AvatarSize.Card, describe = false)
            Column(Modifier.weight(1f)) {
                Text(groupTitle(group), style = MaterialTheme.typography.titleLarge)
                Text(
                    stringResource(kindLabel(group)),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Icon(painterResource(R.drawable.ic_chevron_right), contentDescription = null, tint = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Text(
            stringResource(R.string.conversation_info_group_footer),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(horizontal = 16.dp),
        )
    }
}

/** A switch with its one-line footer; the row toggles it, and reads as one switch. */
@Composable
private fun SwitchRow(title: Int, footer: Int, checked: Boolean, tag: String, onChange: (Boolean) -> Unit) {
    ReflowingRow(
        headlineContent = { Text(stringResource(title)) },
        supportingContent = { Text(stringResource(footer)) },
        trailing = RowTrailing.Control,
        trailingContent = { Switch(checked = checked, onCheckedChange = null) },
        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
        modifier = Modifier.toggleable(value = checked, role = Role.Switch, onValueChange = onChange).testTag(tag),
    )
}

/** A label, with its value at the row's end; one node for TalkBack. */
@Composable
private fun ValueItem(label: Int, tag: String, value: @Composable () -> Unit) {
    ReflowingRow(
        headlineContent = { Text(stringResource(label)) },
        trailingContent = value,
        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
        modifier = Modifier.semantics(mergeDescendants = true) {}.testTag(tag),
    )
}

/** A count in the locale's digits. */
@Composable
private fun integerText(value: Long): String =
    NumberFormat.getIntegerInstance(LocalConfiguration.current.locales[0]).format(value)
