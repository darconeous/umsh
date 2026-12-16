package com.voria.umsh.features.remotemanagement

import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.CustomAccessibilityAction
import androidx.compose.ui.semantics.customActions
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import com.voria.umsh.R
import com.voria.umsh.app.Tags
import com.voria.umsh.core.MobileKeyEntryRecord
import com.voria.umsh.core.MobileKeyTable
import com.voria.umsh.core.inspectPublicIdentityBytes
import com.voria.umsh.core.publicIdentityBytes
import com.voria.umsh.designsystem.PeerAvatar
import com.voria.umsh.designsystem.PeerAvatarShape
import com.voria.umsh.designsystem.SectionHeader
import com.voria.umsh.designsystem.isolated
import com.voria.umsh.designsystem.rememberDisplayNames
import com.voria.umsh.designsystem.secondaryClick
import com.voria.umsh.models.LocalIdentity
import com.voria.umsh.models.NodeHint
import com.voria.umsh.models.Octets
import com.voria.umsh.models.PeerSummary
import com.voria.umsh.services.mobilecore.RecordMapping
import com.voria.umsh.designsystem.ReflowingRow

/**
 * Peer nodes (`manage-connectivity.svg` 6; iOS `RemotePeerNodesScreen`):
 * who the device talks to, and who may change it. Two tables of keys,
 * each change sent at once as the whole table (`set_keys`), so there is
 * no Apply. Long press offers Open peer page and Remove; Remove is not
 * offered where the core says the entry must stay (across the mesh, this
 * phone's own and the last administrator). Add a node lists saved peers not
 * already listed.
 */
@Composable
internal fun ColumnScope.PeerNodesContent(
    page: CategoryPage,
    peers: List<PeerSummary>,
    phone: LocalIdentity,
    onChange: (table: MobileKeyTable, add: ByteArray?, remove: ByteArray?) -> Unit,
    onOpenPeer: (address: String) -> Unit,
) {
    val record = page.view.record
    val read = page.reading?.asOfMs != null
    KeyTableSection(
        table = MobileKeyTable.PEERS,
        title = stringResource(R.string.manage_peer_nodes_peers),
        footer = stringResource(R.string.manage_peer_nodes_peers_footer),
        entries = record.peers?.entries,
        read = read,
        peers = peers,
        phone = phone,
        busy = page.busy,
        onChange = onChange,
        onOpenPeer = onOpenPeer,
    )
    Freshness(page)
    if (page.view.card?.supportsAdmin == true) {
        KeyTableSection(
            table = MobileKeyTable.ADMINISTRATORS,
            title = stringResource(R.string.manage_peer_nodes_administrators),
            footer = stringResource(R.string.manage_peer_nodes_administrators_footer),
            entries = record.administrators?.entries,
            read = read,
            peers = peers,
            phone = phone,
            busy = page.busy,
            onChange = onChange,
            onOpenPeer = onOpenPeer,
        )
    }
}

@Composable
private fun KeyTableSection(
    table: MobileKeyTable,
    title: String,
    footer: String,
    entries: List<MobileKeyEntryRecord>?,
    read: Boolean,
    peers: List<PeerSummary>,
    phone: LocalIdentity,
    busy: Boolean,
    onChange: (MobileKeyTable, ByteArray?, ByteArray?) -> Unit,
    onOpenPeer: (String) -> Unit,
) {
    val tableTag = if (table == MobileKeyTable.PEERS) "peers" else "admins"
    SectionHeader(title)
    val listed = entries.orEmpty()
    listed.forEachIndexed { index, entry ->
        KeyRow(
            entry = entry,
            peers = peers,
            phone = phone,
            busy = busy,
            tag = Tags.managePeerNode(tableTag, index),
            onRemove = { onChange(table, null, entry.key) },
            onOpenPeer = onOpenPeer,
        )
    }
    if (listed.isEmpty()) {
        PlainLine(stringResource(if (read) R.string.manage_network_none else R.string.manage_value_not_read), Tags.managePeerNodesEmpty(tableTag))
    }
    AddNodeMenu(listed.map { it.key }, peers, busy, Tags.managePeerNodesAdd(tableTag)) { key -> onChange(table, key, null) }
    Text(
        footer,
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp),
    )
}

/**
 * One key the device holds, as a node: a saved peer by its name, an
 * unsaved one by its hint, this phone as This phone, and bytes that do
 * not read as a key as Unrecognized key. A node this phone knows opens its
 * page; this phone is not a node to go and look at.
 */
@OptIn(ExperimentalFoundationApi::class)
@Composable
internal fun KeyRow(
    entry: MobileKeyEntryRecord,
    peers: List<PeerSummary>,
    phone: LocalIdentity,
    busy: Boolean,
    tag: String,
    onRemove: () -> Unit,
    onOpenPeer: (String) -> Unit,
) {
    val names = rememberDisplayNames()
    val identity = remember(entry.key.toList()) { runCatching { inspectPublicIdentityBytes(entry.key) }.getOrNull() }
    val known = identity?.let { id -> peers.firstOrNull { it.address == id.canonicalAddress } }
    val saved = known?.takeIf { it.isSaved }
    val hint = identity?.let(RecordMapping::hint)
    val title: String
    val subtitle: String?
    when {
        entry.isThisPhone -> {
            title = stringResource(R.string.manage_peer_nodes_this_phone)
            subtitle = phone.advertisedName.ifBlank { null }
        }
        saved != null -> {
            title = names.peer(saved)
            subtitle = stringResource(R.string.manage_peer_nodes_saved)
        }
        hint != null -> {
            title = stringResource(R.string.manage_peer_nodes_unsaved)
            subtitle = isolated(hint.text)
        }
        else -> {
            title = stringResource(R.string.manage_peer_nodes_unrecognized)
            subtitle = null
        }
    }
    val open: (() -> Unit)? = if (!entry.isThisPhone && known != null) ({ onOpenPeer(known.address) }) else null
    val remove: (() -> Unit)? = if (entry.removable && !busy) onRemove else null
    var menu by rememberSaveable { mutableStateOf(false) }
    val openLabel = stringResource(R.string.manage_peer_nodes_open)
    val removeLabel = stringResource(R.string.manage_peer_nodes_remove)
    Box {
        ReflowingRow(
            headlineContent = { Text(title) },
            supportingContent = subtitle?.let { { Text(it) } },
            leadingContent = {
                when {
                    entry.isThisPhone -> PeerAvatar(phone.hint, PeerAvatarShape.Circle, describe = false)
                    saved != null -> PeerAvatar(saved, describe = false)
                    else -> PeerAvatar(hint ?: NodeHint(Octets(ByteArray(0)), ""), PeerAvatarShape.Hexagon, describe = false)
                }
            },
            colors = ListItemDefaults.colors(containerColor = Color.Transparent),
            modifier = Modifier
                .secondaryClick(if (open != null || remove != null) ({ menu = true }) else null)
                .then(
                    if (open != null || remove != null) {
                        Modifier.combinedClickable(
                            onClickLabel = open?.let { openLabel },
                            onLongClickLabel = stringResource(R.string.peer_actions),
                            onLongClick = { menu = true },
                            onClick = { open?.invoke() ?: run { menu = true } },
                        )
                    } else {
                        Modifier
                    },
                )
                .semantics(mergeDescendants = true) {
                    customActions = listOfNotNull(
                        open?.let { CustomAccessibilityAction(openLabel) { it(); true } },
                        remove?.let { CustomAccessibilityAction(removeLabel) { it(); true } },
                    )
                }
                .testTag(tag),
        )
        DropdownMenu(expanded = menu, onDismissRequest = { menu = false }, modifier = Modifier.testTag(Tags.MANAGE_PEER_NODE_MENU)) {
            open?.let {
                DropdownMenuItem(
                    text = { Text(openLabel) },
                    onClick = {
                        menu = false
                        it()
                    },
                    modifier = Modifier.testTag(Tags.MANAGE_PEER_NODE_OPEN),
                )
            }
            remove?.let {
                DropdownMenuItem(
                    text = { Text(removeLabel, color = MaterialTheme.colorScheme.error) },
                    onClick = {
                        menu = false
                        it()
                    },
                    modifier = Modifier.testTag(Tags.MANAGE_PEER_NODE_REMOVE),
                )
            }
        }
    }
}

/**
 * Add a node: saved peers not already listed, and only those whose key
 * this phone can produce. Everything here is by public key, so a node
 * known by address alone cannot be added. Absent with nothing to add.
 */
@Composable
internal fun AddNodeMenu(listed: List<ByteArray>, peers: List<PeerSummary>, busy: Boolean, tag: String, onAdd: (ByteArray) -> Unit) {
    val names = rememberDisplayNames()
    val addable = remember(listed.map { it.toList() }, peers) {
        peers.filter { it.isSaved }.mapNotNull { peer ->
            val key = runCatching { publicIdentityBytes(peer.address) }.getOrNull() ?: return@mapNotNull null
            if (listed.any { it.contentEquals(key) }) null else peer to key
        }
    }
    if (addable.isEmpty()) return
    var open by rememberSaveable { mutableStateOf(false) }
    Box {
        ActionButton(stringResource(R.string.manage_peer_nodes_add), tag, enabled = !busy) { open = true }
        DropdownMenu(expanded = open, onDismissRequest = { open = false }, modifier = Modifier.testTag(Tags.MANAGE_PEER_NODE_ADD_MENU)) {
            addable.forEachIndexed { index, (peer, key) ->
                DropdownMenuItem(
                    text = { Text(names.peer(peer)) },
                    leadingIcon = { PeerAvatar(peer, size = com.voria.umsh.designsystem.AvatarSize.TopBar, describe = false) },
                    onClick = {
                        open = false
                        onAdd(key)
                    },
                    modifier = Modifier.testTag(Tags.managePeerNodeAddItem(index)),
                )
            }
        }
    }
}
