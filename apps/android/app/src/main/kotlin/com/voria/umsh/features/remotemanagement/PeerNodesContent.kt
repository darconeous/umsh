package com.voria.umsh.features.remotemanagement

import android.icu.text.NumberFormat
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.CustomAccessibilityAction
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.customActions
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.voria.umsh.R
import com.voria.umsh.app.NodePickerUse
import com.voria.umsh.app.Tags
import com.voria.umsh.core.MobileKeyEntryRecord
import com.voria.umsh.core.MobileKeyTable
import com.voria.umsh.core.ulcpMaxDevAdmins
import com.voria.umsh.designsystem.AvatarSize
import com.voria.umsh.designsystem.HintLookupButton
import com.voria.umsh.designsystem.PeerAvatar
import com.voria.umsh.designsystem.PeerAvatarShape
import com.voria.umsh.designsystem.ReflowingRow
import com.voria.umsh.designsystem.RowTrailing
import com.voria.umsh.designsystem.SectionHeader
import com.voria.umsh.designsystem.dimmed
import com.voria.umsh.designsystem.reflowLines
import com.voria.umsh.designsystem.rememberListEnvironment
import com.voria.umsh.designsystem.secondaryClick
import com.voria.umsh.features.peers.nodepicker.nodeDetail
import com.voria.umsh.features.peers.nodepicker.nodeTitle
import com.voria.umsh.models.DisplayNames
import com.voria.umsh.models.LocalIdentity
import com.voria.umsh.models.NodeHint
import com.voria.umsh.models.Octets
import com.voria.umsh.models.PeerSummary
import com.voria.umsh.models.isUnknown
import java.time.Instant
import kotlinx.coroutines.Deferred

/** What Peer nodes asks for: what the device takes at once, and what opens above the page. */
internal class PeerNodesActions(
    val onAddPhone: (MobileKeyTable) -> Unit,
    val onRemove: (MobileKeyTable, key: ByteArray) -> Unit,
    /** Choose the nodes to add. */
    val onAdd: (NodePickerUse) -> Unit,
    val onOpen: (address: String) -> Unit,
    val onLookUp: (address: String) -> Deferred<Unit>,
)

/**
 * Peer nodes (`node-picker.svg` 1 and 7; iOS `RemotePeerNodesScreen`): who
 * may change the device, and who it reaches on its own. Two tables of
 * keys, each change sent at once as the whole table (`set_keys`), so
 * there is no Apply. A tap opens the node's page and a long press offers
 * Remove, which is absent where the core says the entry must stay (across
 * the mesh, this phone's own as administrator).
 *
 * This phone heads a list it is on. Missing from one, it is dimmed beside
 * the button that adds it, apart from what the device holds.
 */
@Composable
internal fun ColumnScope.PeerNodesContent(
    page: CategoryPage,
    peers: List<PeerSummary>,
    phone: LocalIdentity,
    /** The tables this phone was just put on, until the device answers. */
    joining: Set<MobileKeyTable>,
    actions: PeerNodesActions,
) {
    val record = page.view.record
    val administered = page.view.card?.supportsAdmin == true
    if (administered) {
        KeyTableSection(NodePickerUse.DeviceAdministrators, record.administrators?.entries, page, peers, phone, joining, actions)
        Freshness(page)
    }
    KeyTableSection(NodePickerUse.DevicePeers, record.peers?.entries, page, peers, phone, joining, actions)
    if (!administered) Freshness(page)
}

@Composable
private fun KeyTableSection(
    use: NodePickerUse,
    /** Null until the device has said. */
    entries: List<MobileKeyEntryRecord>?,
    page: CategoryPage,
    peers: List<PeerSummary>,
    phone: LocalIdentity,
    joining: Set<MobileKeyTable>,
    actions: PeerNodesActions,
) {
    val table = use.keyTable
    val tag = if (table == MobileKeyTable.PEERS) "peers" else "admins"
    val environment = rememberListEnvironment()
    val listing = remember(entries, peers, environment) {
        entries?.let { PeerNodesListing.of(it, peers, environment.names, environment.collation) }
    }
    // This phone has its place while it is being added.
    val taken = listing?.let { if (it.phone == null && table in joining) it.count + 1 else it.count }
    val isFull = taken != null && use.capacity?.let { taken >= it } == true
    KeyTableHeader(
        stringResource(if (table == MobileKeyTable.PEERS) R.string.manage_peer_nodes_peers else R.string.manage_peer_nodes_administrators),
        listing?.count,
        use.capacity,
        Tags.managePeerNodesCount(tag),
    )
    if (listing == null) {
        PlainLine(stringResource(R.string.manage_value_not_read), Tags.managePeerNodesUnread(tag))
    } else {
        listing.phone?.let { entry ->
            NodeMenuRow(
                tag = Tags.managePeerNodesPhone(tag),
                onOpen = null,
                onRemove = { actions.onRemove(table, entry.key) }.takeIf { entry.removable && !page.busy },
            ) { modifier -> PhoneRow(phone, listed = true, modifier = modifier) }
        }
        listing.rows.forEachIndexed { index, row ->
            // The order follows names as they are learned: an open menu stays with its node.
            key(row.id) {
                NodeKeyRow(
                    row = row,
                    names = environment.names,
                    now = page.now,
                    tag = Tags.managePeerNode(tag, index),
                    onOpen = actions.onOpen,
                    onRemove = { actions.onRemove(table, row.key) }.takeIf { row.removable && !page.busy },
                    onLookUp = actions.onLookUp,
                )
            }
        }
        if (listing.phone == null) {
            PhoneRow(phone, listed = false, modifier = Modifier.testTag(Tags.managePeerNodesPhone(tag))) {
                if (table in joining) {
                    val adding = stringResource(R.string.manage_peer_nodes_adding_phone)
                    CircularProgressIndicator(Modifier.size(24.dp).semantics { contentDescription = adding }, strokeWidth = 2.dp)
                } else {
                    FilledTonalButton(
                        onClick = { actions.onAddPhone(table) },
                        enabled = !isFull && !page.busy,
                        modifier = Modifier.testTag(Tags.managePeerNodesAddPhone(tag)),
                    ) { Text(stringResource(R.string.manage_peer_nodes_add_phone)) }
                }
            }
        }
    }
    AddNodesRow(stringResource(use.title), enabled = listing != null && !isFull, tag = Tags.managePeerNodesAdd(tag)) { actions.onAdd(use) }
    if (table == MobileKeyTable.PEERS) {
        SectionFooter(stringResource(R.string.manage_peer_nodes_peers_footer))
    } else {
        SectionFooter(stringResource(R.string.manage_peer_nodes_administrators_footer))
        // The core says so: across the mesh, removing this phone would be
        // the last request the device answered.
        if (listing?.phone?.removable == false) SectionFooter(stringResource(R.string.manage_peer_nodes_phone_stays))
    }
}

/** The most nodes the table a picker chooses for can hold; null where the device does not say. */
internal val NodePickerUse.capacity: Int?
    get() = when (this) {
        NodePickerUse.DevicePeers -> null
        NodePickerUse.DeviceAdministrators -> ulcpMaxDevAdmins().toInt()
    }

/** A table's name, and how many nodes the device holds in it, of the most it can. */
@Composable
private fun KeyTableHeader(title: String, count: Int?, capacity: Int?, tag: String) {
    val locale = LocalConfiguration.current.locales[0]
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.Bottom) {
        SectionHeader(title, Modifier.weight(1f))
        count?.let {
            Text(
                if (capacity == null) {
                    NumberFormat.getIntegerInstance(locale).format(it.toLong())
                } else {
                    stringResource(R.string.node_count_of_limit, it, capacity)
                },
                style = MaterialTheme.typography.titleSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(start = 8.dp, end = 16.dp, top = 16.dp, bottom = 4.dp).testTag(tag),
            )
        }
    }
}

@Composable
private fun SectionFooter(text: String) {
    Text(
        text,
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
    )
}

/** This phone among a device's nodes; dimmed, with [trailing] to add it, when the device does not list it. */
@Composable
private fun PhoneRow(phone: LocalIdentity, listed: Boolean, modifier: Modifier = Modifier, trailing: (@Composable () -> Unit)? = null) {
    val dim = if (listed) Modifier else Modifier.dimmed()
    ReflowingRow(
        headlineContent = { Text(stringResource(R.string.manage_peer_nodes_this_phone), dim) },
        supportingContent = phone.advertisedName.ifBlank { null }?.let { { Text(it, dim) } },
        leadingContent = { PeerAvatar(phone.hint, PeerAvatarShape.Circle, dim, describe = false) },
        trailing = RowTrailing.Control,
        trailingContent = trailing,
        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
        modifier = modifier,
    )
}

/**
 * One key a device holds, as a node: by the name this phone knows it by,
 * or as Unknown node, which [onLookUp] can ask who it is. Bytes that are no
 * key have no page. Shared with device setup, which opens no pages.
 */
@Composable
internal fun NodeKeyRow(
    row: PeerNodesListing.Row,
    names: DisplayNames,
    now: Instant,
    tag: String,
    onOpen: ((address: String) -> Unit)?,
    onRemove: (() -> Unit)?,
    onLookUp: ((address: String) -> Deferred<Unit>)? = null,
) {
    val peer = row.peer
    val open = if (peer != null && onOpen != null) ({ onOpen(peer.address) }) else null
    NodeMenuRow(tag, open, onRemove) { modifier ->
        ReflowingRow(
            headlineContent = {
                Text(
                    peer?.let { nodeTitle(it, names) } ?: stringResource(R.string.manage_peer_nodes_unrecognized),
                    maxLines = reflowLines(1),
                    overflow = TextOverflow.Ellipsis,
                )
            },
            supportingContent = peer?.let { keyDetail(it, now) }?.let { { Text(it) } },
            leadingContent = {
                if (peer != null) {
                    PeerAvatar(peer, describe = peer.isUnknown)
                } else {
                    PeerAvatar(NodeHint(Octets(ByteArray(0)), ""), PeerAvatarShape.Hexagon, describe = false)
                }
            },
            trailing = RowTrailing.Beside,
            trailingContent = if (peer != null && peer.isUnknown && onLookUp != null) {
                { HintLookupButton({ onLookUp(peer.address) }, Modifier.testTag(Tags.hintLookup(peer.hint.octets.hex()))) }
            } else {
                null
            },
            colors = ListItemDefaults.colors(containerColor = Color.Transparent),
            modifier = modifier,
        )
    }
}

/** What is known about a listed node, and whether it is saved. Unknown node already says it is not. */
@Composable
private fun keyDetail(peer: PeerSummary, now: Instant): String? {
    val detail = nodeDetail(peer, now)
    return when {
        peer.isSaved || peer.isCompanionRadio || peer.isUnknown -> detail
        detail == null -> stringResource(R.string.manage_peer_nodes_not_saved)
        else -> stringResource(R.string.manage_peer_nodes_not_saved_detail, detail)
    }
}

/**
 * A row whose long press, or right click, offers what can be done with it;
 * a tap opens the node, or the menu where there is nothing to open. The
 * [row] is drawn with the modifier it is given.
 */
@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun NodeMenuRow(tag: String, onOpen: (() -> Unit)?, onRemove: (() -> Unit)?, row: @Composable (Modifier) -> Unit) {
    var menu by rememberSaveable { mutableStateOf(false) }
    val openLabel = stringResource(R.string.manage_peer_nodes_open)
    val removeLabel = stringResource(R.string.manage_peer_nodes_remove)
    val actionsLabel = stringResource(R.string.peer_actions)
    val acts = onOpen != null || onRemove != null
    Box {
        row(
            Modifier
                .secondaryClick(if (acts) ({ menu = true }) else null)
                .then(
                    if (acts) {
                        Modifier.combinedClickable(
                            onClickLabel = if (onOpen != null) openLabel else actionsLabel,
                            onLongClickLabel = actionsLabel,
                            onLongClick = { menu = true },
                            onClick = { onOpen?.invoke() ?: run { menu = true } },
                        )
                    } else {
                        Modifier
                    },
                )
                .semantics(mergeDescendants = true) {
                    onRemove?.let { remove -> customActions = listOf(CustomAccessibilityAction(removeLabel) { remove(); true }) }
                }
                .testTag(tag),
        )
        DropdownMenu(expanded = menu && acts, onDismissRequest = { menu = false }, modifier = Modifier.testTag(Tags.MANAGE_PEER_NODE_MENU)) {
            onOpen?.let {
                DropdownMenuItem(
                    text = { Text(openLabel) },
                    onClick = {
                        menu = false
                        it()
                    },
                    modifier = Modifier.testTag(Tags.MANAGE_PEER_NODE_OPEN),
                )
            }
            onRemove?.let {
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

/** The last row of a list of nodes: opens the picker that adds to it. */
@Composable
internal fun AddNodesRow(label: String, enabled: Boolean, tag: String, onClick: () -> Unit) {
    val dim = if (enabled) Modifier else Modifier.dimmed()
    val primary = MaterialTheme.colorScheme.primary
    ReflowingRow(
        headlineContent = { Text(label, dim, color = primary) },
        leadingContent = {
            // As wide as the avatars above, so the labels line up.
            Box(Modifier.width(AvatarSize.List), contentAlignment = Alignment.Center) {
                Icon(painterResource(R.drawable.ic_add), contentDescription = null, modifier = dim, tint = primary)
            }
        },
        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
        modifier = Modifier.clickable(enabled = enabled, role = Role.Button, onClick = onClick).testTag(tag),
    )
}
