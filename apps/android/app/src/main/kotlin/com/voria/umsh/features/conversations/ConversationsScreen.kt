package com.voria.umsh.features.conversations

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.calculateEndPadding
import androidx.compose.foundation.layout.calculateStartPadding
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.material3.Button
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExtendedFloatingActionButton
import androidx.compose.material3.ListItemDefaults
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.semantics.Role
import com.voria.umsh.designsystem.FAB_CLEARANCE
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.voria.umsh.R
import com.voria.umsh.app.LocalAppRuntime
import com.voria.umsh.app.ScrollToTopOnReselect
import com.voria.umsh.app.Tags
import com.voria.umsh.app.runtimeViewModel
import com.voria.umsh.designsystem.ConfirmDialog
import com.voria.umsh.designsystem.DetailPane
import com.voria.umsh.designsystem.EmptyState
import com.voria.umsh.designsystem.FailureDialog
import com.voria.umsh.designsystem.UmshScaffold
import com.voria.umsh.designsystem.UmshTopAppBar
import com.voria.umsh.features.groups.GroupChatChooser
import com.voria.umsh.features.peers.AddPeerExit
import com.voria.umsh.features.scanner.ScanAction
import com.voria.umsh.features.scanner.ScannedCode
import com.voria.umsh.features.scanner.ScannedCodePreview
import com.voria.umsh.designsystem.rememberListEnvironment
import com.voria.umsh.designsystem.userIsolated
import com.voria.umsh.designsystem.UmshBottomSheet
import com.voria.umsh.designsystem.ReflowingRow
import com.voria.umsh.designsystem.CenteredScrolling

/**
 * The Conversations root (`conversation-list.svg`): every conversation,
 * newest activity first, with Search in the top app bar. A swipe toward
 * the start, or the row's TalkBack action, asks before deleting a direct
 * conversation or leaving a group's chat. New chat opens its sheet
 * (board 6), whose New message is Add peer above this list ([onNewMessage],
 * D11) and whose New group chat opens its own sheet (`new-group-chat.svg`).
 * Scan opens the QR scanner ([onScan]; absent without a camera); a code
 * it reads comes back as [scanned], previewed over the list
 * ([onScannedExit] takes the way out).
 *
 * [current] is whether the shell has the list as a page shown, not only
 * behind a back preview: only then may search take focus. [selected] is
 * the conversation shown beside the list, highlighted; [onOpen] opens one.
 * A thread showing a removed one is the shell's to close.
 */
@Composable
fun ConversationsScreen(
    current: Boolean,
    selected: String?,
    onOpen: (String) -> Unit,
    /** The Requests row: message requests, above the list. */
    onOpenRequests: () -> Unit,
    onNewMessage: () -> Unit,
    reselects: Int,
    /** New group chat's Join a group…: Join group, whose join opens the conversation. */
    onJoinGroup: () -> Unit = {},
    onScan: (() -> Unit)? = null,
    scanned: ScannedCode? = null,
    onScannedExit: (AddPeerExit) -> Unit = {},
) {
    val runtime = LocalAppRuntime.current
    val environment = rememberListEnvironment()
    val viewModel = runtimeViewModel { ConversationsViewModel(it, environment) }
    LaunchedEffect(environment) { viewModel.setEnvironment(environment) }
    val content by viewModel.content.collectAsStateWithLifecycle()
    val searching by viewModel.searching.collectAsStateWithLifecycle()
    val query by viewModel.query.collectAsStateWithLifecycle()
    val results by viewModel.results.collectAsStateWithLifecycle()
    val pending by viewModel.pendingRemoval.collectAsStateWithLifecycle()
    val failure by viewModel.failure.collectAsStateWithLifecycle()
    val now by runtime.now.collectAsStateWithLifecycle()
    val requestCount by viewModel.requestCount.collectAsStateWithLifecycle()

    val open by rememberUpdatedState(onOpen)
    LaunchedEffect(viewModel) { viewModel.opened.collect { open(it) } }

    val list = rememberLazyListState()
    ScrollToTopOnReselect(reselects, list)
    val newChat by viewModel.newChatShown.collectAsStateWithLifecycle()
    val groupChat by viewModel.groupChatShown.collectAsStateWithLifecycle()
    val chooserGroups by viewModel.chooserGroups.collectAsStateWithLifecycle()

    Box(Modifier.fillMaxSize()) {
        UmshScaffold(
            topBar = {
                UmshTopAppBar(
                    stringResource(R.string.nav_conversations),
                    actions = {
                        IconButton(onClick = { viewModel.setSearching(true) }, modifier = Modifier.testTag(Tags.CONVERSATIONS_SEARCH)) {
                            Icon(painterResource(R.drawable.ic_search), contentDescription = stringResource(R.string.action_search))
                        }
                        onScan?.let { ScanAction(it, Modifier.testTag(Tags.CONVERSATIONS_SCAN)) }
                    },
                )
            },
            modifier = Modifier.testTag(Tags.CONVERSATIONS_ROOT),
            floatingActionButton = {
                // Board 2's own buttons stand in for it on the empty list.
                if (content is ConversationsContent.Rows) {
                    ExtendedFloatingActionButton(
                        text = { Text(stringResource(R.string.new_chat)) },
                        // Material hides an icon-and-label FAB's label from TalkBack; the icon speaks it.
                        icon = { Icon(painterResource(R.drawable.ic_edit), contentDescription = stringResource(R.string.new_chat)) },
                        onClick = { viewModel.showNewChat(true) },
                        modifier = Modifier.testTag(Tags.CONVERSATIONS_NEW_CHAT),
                    )
                }
            },
        ) { padding ->
            when (val shown = content) {
                ConversationsContent.Loading -> Loading(Modifier.padding(padding))
                ConversationsContent.Empty -> Column(Modifier.padding(padding)) {
                    if (requestCount > 0) RequestsRow(requestCount, onOpenRequests)
                    Empty(Modifier.weight(1f), onNewMessage, onGroupChat = { viewModel.showGroupChat(true) })
                }
                is ConversationsContent.Rows -> LazyColumn(
                    state = list,
                    // The last row clears the New chat button.
                    contentPadding = PaddingValues(
                        start = padding.calculateStartPadding(LocalLayoutDirection.current),
                        top = padding.calculateTopPadding(),
                        end = padding.calculateEndPadding(LocalLayoutDirection.current),
                        bottom = padding.calculateBottomPadding() + FAB_CLEARANCE,
                    ),
                    modifier = Modifier.fillMaxSize().testTag(Tags.CONVERSATION_LIST),
                ) {
                    if (requestCount > 0) {
                        item(key = REQUESTS_ROW_KEY) { RequestsRow(requestCount, onOpenRequests) }
                    }
                    items(shown.rows, key = { it.address }) { row ->
                        SwipeToRemove(row.removal, onRemove = { viewModel.askToRemove(row.removal) }) {
                            ConversationRowItem(
                                row = row,
                                now = now,
                                selected = row.address == selected,
                                onOpen = { onOpen(row.address) },
                                onRemove = { viewModel.askToRemove(row.removal) },
                                modifier = Modifier.testTag(Tags.conversationRow(row.address)),
                            )
                        }
                    }
                }
            }
        }
        if (searching) {
            ConversationSearch(
                current = current,
                query = query,
                results = results,
                names = environment.names,
                now = now,
                onQueryChange = viewModel::setQuery,
                onClose = { viewModel.setSearching(false) },
                onOpenConversation = { address ->
                    viewModel.setSearching(false)
                    onOpen(address)
                },
                onOpenPeer = viewModel::open,
                onOpenGroup = viewModel::open,
            )
        }
    }

    if (newChat) {
        NewChatSheet(
            onNewMessage = {
                viewModel.showNewChat(false)
                onNewMessage()
            },
            onGroupChat = { viewModel.showGroupChat(true) },
            onDismiss = { viewModel.showNewChat(false) },
        )
    }
    if (groupChat) {
        GroupChatChooser(
            chooserGroups,
            onOpen = viewModel::open,
            onJoin = {
                viewModel.showGroupChat(false)
                onJoinGroup()
            },
            onDismiss = { viewModel.showGroupChat(false) },
        )
    }
    ScannedCodePreview(scanned, onScannedExit)
    pending?.let { removal -> RemovalDialog(removal, viewModel::confirmRemoval, viewModel::cancelRemoval) }
    failure?.let { shown ->
        val (title, body) = when (shown) {
            is ListFailure.NotRemoved -> when (shown.removal) {
                is Removal.Delete -> R.string.delete_failed_title
                is Removal.Leave -> R.string.leave_failed_title
            } to R.string.remove_failed_body
            is ListFailure.NotOpened -> R.string.open_failed_title to R.string.open_failed_body
        }
        FailureDialog(stringResource(title), stringResource(body), shown.error, viewModel::dismissFailure)
    }
}

/** Board 8 (delete a direct conversation) and board 9 (leave a group's chat). */
@Composable
private fun RemovalDialog(removal: Removal, onConfirm: () -> Unit, onDismiss: () -> Unit) = when (removal) {
    is Removal.Delete -> ConfirmDialog(
        title = stringResource(R.string.delete_conversation_title),
        body = stringResource(R.string.delete_conversation_body, userIsolated(removal.peerName)),
        confirm = stringResource(R.string.delete_conversation_confirm),
        onConfirm = onConfirm,
        onDismiss = onDismiss,
    )
    is Removal.Leave -> ConfirmDialog(
        title = stringResource(R.string.leave_chat_title, userIsolated(removal.groupTitle)),
        body = stringResource(R.string.leave_chat_body),
        confirm = stringResource(R.string.leave_chat_confirm),
        onConfirm = onConfirm,
        onDismiss = onDismiss,
    )
}

/** Board 3: until the first read, a list that has not been read never claims to be empty. */
@Composable
private fun Loading(modifier: Modifier) {
    Column(
        modifier.fillMaxSize().padding(horizontal = 24.dp).testTag(Tags.CONVERSATIONS_LOADING),
        verticalArrangement = Arrangement.spacedBy(16.dp, Alignment.CenterVertically),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        CircularProgressIndicator(Modifier.size(32.dp))
        Text(
            stringResource(R.string.conversations_loading),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            textAlign = TextAlign.Center,
        )
    }
}

/** The Requests row's key among the conversations': never an address. */
private const val REQUESTS_ROW_KEY = "umsh.requests"

/** Board 2: the two ways in, New message and Group chat. */
@Composable
private fun Empty(modifier: Modifier, onNewMessage: () -> Unit, onGroupChat: () -> Unit) {
    CenteredScrolling(modifier.padding(horizontal = 24.dp).testTag(Tags.CONVERSATIONS_EMPTY), spacing = 12.dp) {
        Icon(
            painterResource(R.drawable.ic_forum_outlined),
            contentDescription = null,
            tint = MaterialTheme.colorScheme.outline,
            modifier = Modifier.size(40.dp),
        )
        Text(
            stringResource(R.string.conversations_empty_title),
            style = MaterialTheme.typography.titleMedium,
            textAlign = TextAlign.Center,
            modifier = Modifier.semantics { heading() },
        )
        Text(
            stringResource(R.string.conversations_empty_body),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            textAlign = TextAlign.Center,
        )
        // Flows onto a second row on a narrow screen or with large text, so a label never splits.
        FlowRow(
            Modifier.padding(top = 4.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.CenterHorizontally),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Button(onClick = onNewMessage, modifier = Modifier.testTag(Tags.CONVERSATIONS_EMPTY_NEW_MESSAGE)) {
                Text(stringResource(R.string.new_message))
            }
            FilledTonalButton(onClick = onGroupChat, modifier = Modifier.testTag(Tags.CONVERSATIONS_EMPTY_GROUP_CHAT)) {
                Text(stringResource(R.string.group_chat))
            }
        }
    }
}

/**
 * New chat (board 6): the ways into a conversation. New message finds or
 * adds a peer (Add peer); New group chat picks a joined group, or
 * joins one (`new-group-chat.svg`), in a sheet that replaces this one.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun NewChatSheet(onNewMessage: () -> Unit, onGroupChat: () -> Unit, onDismiss: () -> Unit) {
    UmshBottomSheet(onDismissRequest = onDismiss, modifier = Modifier.testTag(Tags.NEW_CHAT_SHEET)) {
        Column(Modifier.fillMaxWidth().navigationBarsPadding().padding(bottom = 16.dp)) {
            Text(
                stringResource(R.string.new_chat),
                style = MaterialTheme.typography.titleLarge,
                modifier = Modifier.padding(horizontal = 24.dp, vertical = 8.dp).semantics { heading() },
            )
            ReflowingRow(
                headlineContent = { Text(stringResource(R.string.new_message)) },
                supportingContent = { Text(stringResource(R.string.new_message_detail)) },
                colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                modifier = Modifier
                    .clickable(role = Role.Button, onClick = onNewMessage)
                    .padding(horizontal = 8.dp)
                    .testTag(Tags.NEW_CHAT_MESSAGE),
            )
            ReflowingRow(
                headlineContent = { Text(stringResource(R.string.new_group_chat)) },
                supportingContent = { Text(stringResource(R.string.new_group_chat_detail)) },
                colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                modifier = Modifier
                    .clickable(role = Role.Button, onClick = onGroupChat)
                    .padding(horizontal = 8.dp)
                    .testTag(Tags.NEW_CHAT_GROUP),
            )
        }
    }
}

/** The empty detail pane beside the list (D12). */
@Composable
fun NoConversationSelected() {
    DetailPane {
        EmptyState(R.drawable.ic_forum_outlined, stringResource(R.string.no_conversation_selected), Modifier.testTag(Tags.EMPTY_DETAIL))
    }
}
