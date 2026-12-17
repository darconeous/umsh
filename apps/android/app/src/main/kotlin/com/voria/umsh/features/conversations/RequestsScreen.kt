package com.voria.umsh.features.conversations

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.contentColorFor
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.CustomAccessibilityAction
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.customActions
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.ViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewModelScope
import com.voria.umsh.R
import com.voria.umsh.app.AppRuntime
import com.voria.umsh.app.LocalAppRuntime
import com.voria.umsh.app.Tags
import com.voria.umsh.app.runtimeViewModel
import com.voria.umsh.designsystem.ConfirmDialog
import com.voria.umsh.designsystem.DetailPane
import com.voria.umsh.designsystem.EmptyState
import com.voria.umsh.designsystem.FailureDialog
import com.voria.umsh.designsystem.IdentifierText
import com.voria.umsh.designsystem.PeerAvatar
import com.voria.umsh.designsystem.PeerAvatarShape
import com.voria.umsh.designsystem.ReflowingRow
import com.voria.umsh.designsystem.UmshScaffold
import com.voria.umsh.designsystem.UmshTopAppBar
import com.voria.umsh.designsystem.isolated
import com.voria.umsh.designsystem.listTimeText
import com.voria.umsh.designsystem.userIsolated
import com.voria.umsh.models.ChatMessage
import com.voria.umsh.models.MessageRequest
import com.voria.umsh.services.mobilecore.AppLog
import com.voria.umsh.services.notifications.NotificationText
import java.text.NumberFormat
import java.time.Instant
import kotlin.coroutines.cancellation.CancellationException
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

/** What a request action did not do, reported in a dialog. */
sealed interface RequestFailure {
    val error: Throwable

    data class NotDeleted(override val error: Throwable) : RequestFailure
    data class NotAccepted(override val error: Throwable) : RequestFailure
    data class NotSaved(override val error: Throwable) : RequestFailure
}

/** What the Requests page and a request's thread do: one, so the two cannot drift apart. */
class RequestsViewModel(private val runtime: AppRuntime) : ViewModel() {
    /** Most recent first; null before the first read. */
    val requests: StateFlow<List<MessageRequest>?> =
        runtime.appState.map { it?.requests }
            .stateIn(viewModelScope, SharingStarted.WhileSubscribed(STOP_TIMEOUT_MS), runtime.appState.value?.requests)

    private val _pendingDeletion = MutableStateFlow<MessageRequest?>(null)

    /** The request whose deletion is being confirmed. */
    val pendingDeletion: StateFlow<MessageRequest?> = _pendingDeletion.asStateFlow()

    private val _deletingAll = MutableStateFlow(false)
    val deletingAll: StateFlow<Boolean> = _deletingAll.asStateFlow()

    private val _saved = MutableStateFlow<Set<String>>(emptySet())

    /** Requests whose sender was saved here, by address. */
    val saved: StateFlow<Set<String>> = _saved.asStateFlow()

    private val _failure = MutableStateFlow<RequestFailure?>(null)
    val failure: StateFlow<RequestFailure?> = _failure.asStateFlow()

    // Held until the screen takes it, as the conversation list's are.
    private val _opened = Channel<String>(Channel.BUFFERED)

    /** The conversation an accepted request became, to open. Each is delivered once. */
    val opened: Flow<String> = _opened.receiveAsFlow()

    fun accept(request: MessageRequest) =
        perform({ runtime.acceptMessageRequest(request.address) }, RequestFailure::NotAccepted) { _opened.trySend(it) }

    /** Save the sender as a peer. A direct request is accepted by it, and opens. */
    fun save(request: MessageRequest) =
        perform({ runtime.savePeer(request.senderAddress, alias = null, startConversation = false) }, RequestFailure::NotSaved) {
            _saved.update { it + request.address }
            if (request.acceptable) _opened.trySend(request.address)
        }

    fun askToDelete(request: MessageRequest) {
        _pendingDeletion.value = request
    }

    fun cancelDeletion() {
        _pendingDeletion.value = null
    }

    fun confirmDeletion() {
        val request = _pendingDeletion.value ?: return
        _pendingDeletion.value = null
        perform({ runtime.declineMessageRequest(request.address) }, RequestFailure::NotDeleted) { }
    }

    fun askToDeleteAll(asking: Boolean) {
        _deletingAll.value = asking
    }

    fun confirmDeleteAll() {
        _deletingAll.value = false
        perform({ runtime.declineAllMessageRequests() }, RequestFailure::NotDeleted) { }
    }

    /** Seen: its unread messages are read. Nothing to report if it fails; it stays unread. */
    fun markRead(request: MessageRequest) {
        if (request.unreadCount <= 0) return
        val deferred = runtime.markMessageRequestRead(request.address)
        viewModelScope.launch {
            try {
                deferred.await()
            } catch (error: CancellationException) {
                throw error
            } catch (error: Exception) {
                AppLog.w(TAG, "request not marked read: ${error.javaClass.simpleName}")
            }
        }
    }

    fun dismissFailure() {
        _failure.value = null
    }

    /** Await a runtime command (it runs in the runtime's scope, not this one), and report how it went. */
    private fun <T> perform(command: () -> Deferred<T>, failure: (Throwable) -> RequestFailure, done: (T) -> Unit) {
        val deferred = command()
        viewModelScope.launch {
            try {
                done(deferred.await())
            } catch (error: CancellationException) {
                throw error
            } catch (error: Exception) {
                AppLog.w(TAG, "request command failed: ${error.javaClass.simpleName}")
                _failure.value = failure(error)
            }
        }
    }

    private companion object {
        const val TAG = "umsh.requests"
        const val STOP_TIMEOUT_MS = 5_000L
    }
}

/**
 * The row above the conversation list that opens Requests, with how many
 * wait. Shown only while there are some.
 */
@Composable
internal fun RequestsRow(count: Int, onOpen: () -> Unit, modifier: Modifier = Modifier) {
    val description = pluralStringResource(R.plurals.requests_row_count, count, count)
    ReflowingRow(
        headlineContent = { Text(stringResource(R.string.requests_title)) },
        leadingContent = {
            Icon(
                painterResource(R.drawable.ic_inbox),
                contentDescription = null,
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        },
        trailingContent = {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(NumberFormat.getIntegerInstance().format(count), color = MaterialTheme.colorScheme.onSurfaceVariant)
                Icon(
                    painterResource(R.drawable.ic_chevron_right),
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.outline,
                )
            }
        },
        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
        modifier = modifier
            .clickable(onClick = onOpen)
            .semantics(mergeDescendants = true) { contentDescription = description }
            .testTag(Tags.REQUESTS_ROW),
    )
}

/**
 * Requests: what senders the user has not accepted sent, newest first.
 * A row opens its thread; Accept (a direct request only) opens it as a
 * conversation; Delete asks first, as does Delete all.
 */
@Composable
fun RequestsScreen(onBack: (() -> Unit)?, onOpenRequest: (String) -> Unit, onOpenConversation: (String) -> Unit) {
    val runtime = LocalAppRuntime.current
    val viewModel = runtimeViewModel { RequestsViewModel(it) }
    val requests by viewModel.requests.collectAsStateWithLifecycle()
    val now by runtime.now.collectAsStateWithLifecycle()
    val shown = requests.orEmpty()

    val open by rememberUpdatedState(onOpenConversation)
    LaunchedEffect(viewModel) { viewModel.opened.collect { open(it) } }

    // On screen: their notification has said what it had to.
    DisposableEffect(Unit) {
        runtime.visibleConversation.value = NotificationText.REQUESTS_TAG
        onDispose { runtime.visibleConversation.compareAndSet(NotificationText.REQUESTS_TAG, null) }
    }

    DetailPane {
        UmshScaffold(
            topBar = {
                UmshTopAppBar(
                    stringResource(R.string.requests_title),
                    onBack = onBack,
                    actions = {
                        if (shown.isNotEmpty()) {
                            TextButton(onClick = { viewModel.askToDeleteAll(true) }, modifier = Modifier.testTag(Tags.REQUESTS_DELETE_ALL)) {
                                Text(stringResource(R.string.requests_delete_all), color = MaterialTheme.colorScheme.error)
                            }
                        }
                    },
                )
            },
            modifier = Modifier.testTag(Tags.REQUESTS_PAGE),
        ) { padding ->
            if (requests != null && shown.isEmpty()) {
                EmptyState(R.drawable.ic_inbox, stringResource(R.string.requests_empty), Modifier.padding(padding))
            } else {
                LazyColumn(Modifier.fillMaxSize().testTag(Tags.REQUESTS_LIST), contentPadding = padding) {
                    items(shown, key = { it.address }) { request ->
                        RequestRowItem(
                            request,
                            now,
                            onOpen = { onOpenRequest(request.address) },
                            onAccept = if (request.acceptable) ({ viewModel.accept(request) }) else null,
                            onDelete = { viewModel.askToDelete(request) },
                            modifier = Modifier.testTag(Tags.requestRow(request.address)),
                        )
                    }
                }
            }
        }
    }
    RequestDialogs(viewModel)
}

/** The confirmations and the failure dialog both request pages show. */
@Composable
private fun RequestDialogs(viewModel: RequestsViewModel) {
    val pending by viewModel.pendingDeletion.collectAsStateWithLifecycle()
    val deletingAll by viewModel.deletingAll.collectAsStateWithLifecycle()
    val failure by viewModel.failure.collectAsStateWithLifecycle()
    if (pending != null) {
        ConfirmDialog(
            title = stringResource(R.string.request_delete_title),
            body = stringResource(R.string.request_delete_body),
            confirm = stringResource(R.string.request_delete),
            onConfirm = viewModel::confirmDeletion,
            onDismiss = viewModel::cancelDeletion,
        )
    }
    if (deletingAll) {
        ConfirmDialog(
            title = stringResource(R.string.requests_delete_all_title),
            body = stringResource(R.string.requests_delete_all_body),
            confirm = stringResource(R.string.requests_delete_all),
            onConfirm = viewModel::confirmDeleteAll,
            onDismiss = { viewModel.askToDeleteAll(false) },
        )
    }
    failure?.let { shown ->
        val title = when (shown) {
            is RequestFailure.NotDeleted -> R.string.request_delete_failed_title
            is RequestFailure.NotAccepted -> R.string.request_accept_failed_title
            is RequestFailure.NotSaved -> R.string.request_save_failed_title
        }
        FailureDialog(stringResource(title), stringResource(R.string.request_failed_body), shown.error, viewModel::dismissFailure)
    }
}

/** The sender's hint, as the request shows them: the only name it has that nothing could forge. */
private fun MessageRequest.shownName(): String = senderHint?.text ?: senderAddress

/**
 * One request: its sender's hint and avatar, "via group" when it came over
 * a group, the last message, its time, and a dot while unread. Accept and
 * Delete are the row's buttons, and its TalkBack actions.
 */
@Composable
private fun RequestRowItem(
    request: MessageRequest,
    now: Instant,
    onOpen: () -> Unit,
    onAccept: (() -> Unit)?,
    onDelete: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val unread = request.unreadCount > 0
    val colors = MaterialTheme.colorScheme
    val acceptLabel = stringResource(R.string.request_accept)
    val deleteLabel = stringResource(R.string.request_delete)
    val unreadLabel = stringResource(R.string.request_unread)
    Column(
        modifier
            .clickable(onClick = onOpen)
            .semantics {
                customActions = listOfNotNull(
                    onAccept?.let { CustomAccessibilityAction(acceptLabel) { it(); true } },
                    CustomAccessibilityAction(deleteLabel) { onDelete(); true },
                )
            },
    ) {
        ReflowingRow(
            headlineContent = {
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.Center) {
                    IdentifierText(
                        request.shownName(),
                        style = MaterialTheme.typography.bodyLarge.copy(fontWeight = if (unread) FontWeight.SemiBold else null),
                        modifier = Modifier.align(Alignment.CenterVertically),
                    )
                    if (request.viaGroup) {
                        Text(
                            stringResource(R.string.request_via_group),
                            style = MaterialTheme.typography.labelSmall,
                            modifier = Modifier
                                .align(Alignment.CenterVertically)
                                .background(colors.surfaceContainerHighest, CircleShape)
                                .padding(horizontal = 6.dp, vertical = 1.dp)
                                .testTag(Tags.REQUEST_VIA_GROUP),
                        )
                    }
                }
            },
            supportingContent = request.lastMessage?.takeIf { !it.isDeleted }?.let { last ->
                {
                    Text(
                        last.body,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        color = if (unread) colors.onSurface else colors.onSurfaceVariant,
                    )
                }
            },
            leadingContent = request.senderHint?.let { hint -> { PeerAvatar(hint, PeerAvatarShape.Circle) } },
            trailingContent = {
                Column(horizontalAlignment = Alignment.End, verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    request.lastMessage?.createdAtMs?.takeIf { it > 0 }?.let {
                        Text(
                            listTimeText(Instant.ofEpochMilli(it), now),
                            style = MaterialTheme.typography.labelSmall,
                            color = if (unread) colors.primary else colors.onSurfaceVariant,
                        )
                    }
                    if (unread) {
                        Box(
                            Modifier
                                .size(9.dp)
                                .background(colors.primary, CircleShape)
                                .semantics { contentDescription = unreadLabel }
                                .testTag(Tags.REQUEST_UNREAD),
                        )
                    }
                }
            },
            colors = ListItemDefaults.colors(containerColor = Color.Transparent),
        )
        Row(
            Modifier.fillMaxWidth().padding(start = 16.dp, end = 16.dp, bottom = 8.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
        ) {
            TextButton(onClick = onDelete, modifier = Modifier.testTag(Tags.REQUEST_DELETE)) {
                Text(deleteLabel, color = colors.error)
            }
            onAccept?.let {
                TextButton(onClick = it, modifier = Modifier.testTag(Tags.REQUEST_ACCEPT)) { Text(acceptLabel) }
            }
        }
        HorizontalDivider()
    }
}

/**
 * One request's messages, read-only, over what can be done with it: Accept
 * and Save for a direct request, Save for one over a group, and Delete.
 * Opening it reads it. Once the request is gone (accepted, deleted, here
 * or anywhere), the page goes back.
 */
@Composable
fun RequestThreadScreen(address: String, onBack: (() -> Unit)?, onGone: () -> Unit, onOpenConversation: (String) -> Unit) {
    val runtime = LocalAppRuntime.current
    val viewModel = runtimeViewModel { RequestsViewModel(it) }
    val requests by viewModel.requests.collectAsStateWithLifecycle()
    val saved by viewModel.saved.collectAsStateWithLifecycle()
    val request = requests?.firstOrNull { it.address == address }
    var messages by remember(address) { mutableStateOf<List<ChatMessage>>(emptyList()) }

    val open by rememberUpdatedState(onOpenConversation)
    LaunchedEffect(viewModel) { viewModel.opened.collect { open(it) } }
    val gone by rememberUpdatedState(onGone)
    LaunchedEffect(requests != null && request == null) {
        if (requests != null && request == null) gone()
    }

    DisposableEffect(address) {
        runtime.visibleConversation.value = address
        onDispose { runtime.visibleConversation.compareAndSet(address, null) }
    }
    LaunchedEffect(address) {
        runtime.transcriptRevisions
            .map { it[address] ?: 0L }
            .distinctUntilChanged()
            .collect {
                messages = try {
                    runtime.transcriptNewest(address, SHOWN).messages
                } catch (error: CancellationException) {
                    throw error
                } catch (error: Exception) {
                    AppLog.w("umsh.requests", "request transcript unread: ${error.javaClass.simpleName}")
                    messages
                }
            }
    }
    // Apart from the read above: a revision moves before the lists tell of what is unread.
    // On the newest message too, as one may come while the count is being cleared.
    LaunchedEffect(address, request?.unreadCount, request?.lastMessage?.createdAtMs) { request?.let(viewModel::markRead) }

    DetailPane {
        UmshScaffold(
            topBar = { UmshTopAppBar(isolated(request?.shownName() ?: address), onBack = onBack) },
            modifier = Modifier.testTag(Tags.REQUEST_THREAD),
        ) { padding ->
            Column(Modifier.fillMaxSize().padding(padding)) {
                LazyColumn(
                    Modifier.weight(1f).fillMaxWidth(),
                    reverseLayout = true,
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                ) {
                    items(messages.asReversed(), key = { it.ref.key }) { message -> RequestBubble(message) }
                }
                request?.let { shown ->
                    RequestBar(
                        shown,
                        saved = shown.address in saved,
                        onAccept = { viewModel.accept(shown) },
                        onSave = { viewModel.save(shown) },
                        onDelete = { viewModel.askToDelete(shown) },
                    )
                }
            }
        }
    }
    RequestDialogs(viewModel)
}

/** A request's message: a plain bubble on the sender's side, no gestures. */
@Composable
internal fun RequestBubble(message: ChatMessage) {
    val colors = MaterialTheme.colorScheme
    Box(Modifier.fillMaxWidth(), contentAlignment = if (message.isOutbound) Alignment.CenterEnd else Alignment.CenterStart) {
        if (message.isDeleted) {
            Text(
                stringResource(if (message.isOutbound) R.string.message_you_deleted else R.string.message_deleted),
                style = MaterialTheme.typography.bodyMedium,
                fontStyle = FontStyle.Italic,
                color = colors.onSurfaceVariant,
                modifier = Modifier.padding(horizontal = 8.dp),
            )
        } else {
            val fill = if (message.isOutbound) colors.primaryContainer else colors.surfaceContainerHighest

            @Composable
            fun Words(text: String, modifier: Modifier = Modifier) = Text(
                text,
                style = MaterialTheme.typography.bodyLarge,
                color = contentColorFor(fill),
                fontStyle = if (message.isStatus) FontStyle.Italic else null,
                modifier = modifier.padding(horizontal = 12.dp, vertical = 8.dp),
            )

            val shape = RoundedCornerShape(18.dp)
            val sized = Modifier.widthIn(max = 320.dp)
            if (message.pieces.isEmpty()) {
                Surface(color = fill, shape = shape, modifier = sized) { Words(userIsolated(message.body)) }
            } else {
                TornBubble(message.pieces, fill, shape, sized, actions = null) { text, _ ->
                    // Not isolated: each piece starts at its own side of the shared width, by its first strong character.
                    Words(text, Modifier.fillMaxWidth())
                }
            }
        }
    }
}

/** The name the sender gave, marked unverified, over Accept, Save and Delete. */
@Composable
private fun RequestBar(request: MessageRequest, saved: Boolean, onAccept: () -> Unit, onSave: () -> Unit, onDelete: () -> Unit) {
    Surface(color = MaterialTheme.colorScheme.surfaceContainer) {
        Column(
            Modifier.fillMaxWidth().navigationBarsPadding().padding(horizontal = 16.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            request.senderHandle?.let { handle ->
                Text(
                    stringResource(R.string.request_handle_unverified, userIsolated(handle)),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.testTag(Tags.REQUEST_HANDLE),
                )
            }
            FlowRow(horizontalArrangement = Arrangement.spacedBy(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                if (request.acceptable) {
                    Button(onClick = onAccept, modifier = Modifier.weight(1f).testTag(Tags.REQUEST_ACCEPT)) {
                        Text(stringResource(R.string.request_accept))
                    }
                }
                OutlinedButton(onClick = onSave, enabled = !saved, modifier = Modifier.weight(1f).testTag(Tags.REQUEST_SAVE)) {
                    Text(stringResource(if (saved) R.string.request_saved else R.string.request_save))
                }
                OutlinedButton(onClick = onDelete, modifier = Modifier.weight(1f).testTag(Tags.REQUEST_DELETE)) {
                    Text(stringResource(R.string.request_delete), color = MaterialTheme.colorScheme.error)
                }
            }
        }
    }
}

/** How many of a request's newest messages its thread shows: more than the core keeps of one. */
private const val SHOWN = 100
