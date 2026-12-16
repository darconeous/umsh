package com.voria.umsh.features.remotemanagement

import androidx.activity.compose.LocalActivity
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.voria.umsh.R
import com.voria.umsh.app.Tags
import com.voria.umsh.app.runtimeViewModel
import com.voria.umsh.core.MobileCompanionHostRecord
import com.voria.umsh.core.UlcpManageCategory
import com.voria.umsh.core.inspectPublicIdentityBytes
import com.voria.umsh.designsystem.ActionRow
import com.voria.umsh.designsystem.AvatarSize
import com.voria.umsh.designsystem.ConfirmDialog
import com.voria.umsh.designsystem.FailureDialog
import com.voria.umsh.designsystem.PeerAvatar
import com.voria.umsh.designsystem.PeerAvatarShape
import com.voria.umsh.designsystem.ReflowingRow
import com.voria.umsh.designsystem.SectionHeader
import com.voria.umsh.designsystem.UmshColors
import com.voria.umsh.designsystem.ageText
import com.voria.umsh.designsystem.reflowLines
import com.voria.umsh.designsystem.rememberDisplayNames
import com.voria.umsh.features.peers.PeerVerb
import com.voria.umsh.features.peers.PeerVerbs
import com.voria.umsh.features.peers.nodepicker.nodeTitle
import com.voria.umsh.models.PeerSummary
import com.voria.umsh.models.isUnknown
import com.voria.umsh.models.unrecordedPeer
import com.voria.umsh.services.mobilecore.RecordMapping
import com.voria.umsh.services.radio.RadioSnapshot
import java.time.Instant

/** The confirmations Manage device asks for, kept across a rotation. */
private enum class ManageConfirmation { Restart, FactoryReset }

/**
 * Manage device (`manage-device.svg` 1, 2, 10): what the device is, Find
 * this device, the categories it reports something for, Neighbors when
 * opened from a peer page that offers it, and Maintenance.
 *
 * Offered for any node, whether or not it ever said it takes
 * administrators: a device tells only the nodes it lists, so hiding this
 * would hide it exactly where it works, and a device out of reach says so
 * in the strip. Over the mesh it opens from what was last read and asks
 * only on Refresh; off the mesh it asks once on opening (the core decides).
 */
@Composable
fun ManageDeviceScreen(
    target: ManageTarget,
    onBack: (() -> Unit)?,
    onOpenCategory: (UlcpManageCategory) -> Unit,
    /** The node's Neighboring repeaters, on this page's stack; offered for a node whose page offers it. */
    onOpenNeighbors: () -> Unit,
    /** The page of the node this device is the companion radio of, on this page's stack. */
    onOpenPeer: (address: String) -> Unit,
    onEnterDfu: () -> Unit,
) {
    val viewModel = runtimeViewModel { ManageDeviceViewModel(it, target) }
    val state by viewModel.state.collectAsStateWithLifecycle()
    val view by viewModel.view.collectAsStateWithLifecycle()
    val peer by viewModel.peer.collectAsStateWithLifecycle()
    val radio by viewModel.radio.collectAsStateWithLifecycle()
    val now by viewModel.now.collectAsStateWithLifecycle()
    var confirming by rememberSaveable { mutableStateOf<ManageConfirmation?>(null) }
    LaunchedEffect(viewModel) { viewModel.shown() }
    // A node this phone had no record of, now that it has one.
    val nodeToOpen by viewModel.nodeToOpen.collectAsStateWithLifecycle()
    LaunchedEffect(nodeToOpen) {
        nodeToOpen?.let {
            onOpenPeer(it)
            viewModel.nodeOpened()
        }
    }
    val activity = LocalActivity.current
    DisposableEffect(viewModel) {
        onDispose { if (activity?.isChangingConfigurations != true) viewModel.pageHidden() }
    }

    val title = stringResource(R.string.manage_device_title)
    val shown = view
    if (shown == null) {
        ManagementOpening(state, title, onBack, Tags.MANAGE_DEVICE)
        return
    }
    val name = deviceName(shown, peer, radio)
    ManagementScaffold(
        title = title,
        subtitle = name,
        onBack = onBack,
        view = shown,
        onRefresh = if (shown.enteredDfu) null else viewModel::refreshCard,
        onCancel = viewModel::cancel,
        onDismissProblem = viewModel::dismissProblem,
        tag = Tags.MANAGE_DEVICE,
    ) { padding ->
        Box(Modifier.padding(padding).fillMaxWidth(), contentAlignment = Alignment.TopCenter) {
            Column(Modifier.widthIn(max = 600.dp).fillMaxWidth().verticalScroll(rememberScrollState()).padding(bottom = 24.dp)) {
                DeviceCard(shown, peer, name, now, onLocate = viewModel::toggleLocating)
                shown.companionHost?.let { CompanionHostRow(it, viewModel.knownPeers.collectAsStateWithLifecycle().value, onOpen = viewModel::openNode) }
                if (shown.enteredDfu) {
                    DfuEntered()
                } else if (shown.card != null) {
                    val categories = CategoryTable.offered(shown)
                    val neighbors = target is ManageTarget.Peer && peer?.let { PeerVerb.Neighbors in PeerVerbs.offered(it, PeerVerbs.AVAILABLE) } == true
                    if (categories.isNotEmpty() || neighbors) SectionHeader(stringResource(R.string.manage_section_settings))
                    categories.forEach { entry ->
                        NavigationRow(stringResource(entry.title), entry.icon, Tags.manageCategory(entry.category)) { onOpenCategory(entry.category) }
                    }
                    if (neighbors) {
                        NavigationRow(stringResource(R.string.verb_neighbors), R.drawable.ic_cell_tower, Tags.MANAGE_NEIGHBORS, onOpenNeighbors)
                    }
                    // DFU and a factory reset both end in a restart, so a device
                    // that cannot restart is offered none of the three. Each waits for
                    // whatever the device is already doing, since the core would
                    // queue a second command behind it rather than refuse it.
                    if (shown.supportsRestart) {
                        SectionHeader(stringResource(R.string.manage_section_maintenance))
                        ActionRow(stringResource(R.string.manage_enter_dfu), MaterialTheme.colorScheme.primary, Tags.MANAGE_DFU, enabled = !shown.busy, onClick = onEnterDfu)
                        ActionRow(stringResource(R.string.manage_restart), MaterialTheme.colorScheme.primary, Tags.MANAGE_RESTART, enabled = !shown.busy) {
                            confirming = ManageConfirmation.Restart
                        }
                        if (shown.record.offersFactoryReset) {
                            ActionRow(stringResource(R.string.manage_factory_reset), MaterialTheme.colorScheme.error, Tags.MANAGE_FACTORY_RESET, enabled = !shown.busy) {
                                confirming = ManageConfirmation.FactoryReset
                            }
                        }
                    }
                }
                // A device reached through Change a device's settings, not saved yet (`device-setup.svg` 3 note).
                val saveAddress by viewModel.saveAddress.collectAsStateWithLifecycle()
                if (saveAddress != null && peer?.isSaved != true && !shown.enteredDfu) {
                    val saving by viewModel.saving.collectAsStateWithLifecycle()
                    Button(
                        onClick = { viewModel.saveToPeers(shown.card?.deviceName) },
                        enabled = !saving,
                        modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 16.dp).testTag(Tags.SETUP_SAVE_TO_PEERS),
                    ) { Text(stringResource(R.string.setup_save_to_peers)) }
                }
            }
        }
    }

    val saveFailure by viewModel.saveFailure.collectAsStateWithLifecycle()
    saveFailure?.let { error ->
        FailureDialog(stringResource(R.string.setup_save_failed_title), stringResource(R.string.setup_save_failed_body), error, onDismiss = viewModel::dismissSaveFailure)
    }

    when (confirming) {
        ManageConfirmation.Restart -> ConfirmDialog(
            title = stringResource(R.string.manage_restart_title),
            body = stringResource(R.string.manage_restart_body),
            confirm = stringResource(R.string.manage_restart_confirm),
            onConfirm = {
                confirming = null
                viewModel.restart()
            },
            onDismiss = { confirming = null },
        )
        ManageConfirmation.FactoryReset -> ConfirmDialog(
            title = stringResource(R.string.manage_factory_reset_title),
            body = stringResource(R.string.manage_factory_reset_body),
            confirm = stringResource(R.string.manage_factory_reset_confirm),
            onConfirm = {
                confirming = null
                viewModel.factoryReset()
            },
            onDismiss = { confirming = null },
        )
        null -> Unit
    }
}

/**
 * What to call the device: what it calls itself, then what this phone
 * calls the node, then the radio's name.
 */
@Composable
internal fun deviceName(view: ManagedView?, peer: PeerSummary?, radio: RadioSnapshot?): String {
    val names = rememberDisplayNames()
    return view?.card?.deviceName ?: peer?.let(names::peer) ?: radio?.name ?: stringResource(R.string.companion_radio)
}

/** The device card (board 1): avatar, name, model and firmware, when it was asked, and Find this device. */
@Composable
private fun DeviceCard(view: ManagedView, peer: PeerSummary?, name: String, now: Instant, onLocate: () -> Unit) {
    val card = view.card
    Row(
        Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 12.dp).semantics(mergeDescendants = true) {}.testTag(Tags.MANAGE_CARD),
        horizontalArrangement = Arrangement.spacedBy(16.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        peer?.let { PeerAvatar(it, size = AvatarSize.Card, describe = false) }
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(name, style = MaterialTheme.typography.titleLarge)
            val secondary = MaterialTheme.colorScheme.onSurfaceVariant
            if (card != null) {
                val model = card.deviceModel
                val version = card.deviceVersion
                val line = when {
                    model != null && version != null -> stringResource(R.string.manage_card_model_firmware, model, version)
                    version != null -> stringResource(R.string.manage_card_firmware, version)
                    else -> model
                }
                line?.let { Text(it, style = MaterialTheme.typography.bodyMedium, color = secondary) }
                view.cardAsOfMs?.let { asOf ->
                    Text(
                        stringResource(R.string.manage_card_asked, ageText(Instant.ofEpochMilli(asOf), now)),
                        style = MaterialTheme.typography.bodyMedium,
                        color = secondary,
                        modifier = Modifier.testTag(Tags.MANAGE_CARD_ASKED),
                    )
                }
            } else {
                Text(
                    stringResource(if (view.busy) R.string.manage_card_asking else R.string.manage_card_unknown),
                    style = MaterialTheme.typography.bodyMedium,
                    color = secondary,
                    modifier = Modifier.testTag(Tags.MANAGE_CARD_STATE),
                )
            }
        }
    }
    if (card?.supportsAlert == true && !view.enteredDfu) {
        FilledTonalButton(
            onClick = onLocate,
            modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp).testTag(Tags.MANAGE_LOCATE),
        ) {
            Icon(
                painterResource(if (view.locating) R.drawable.ic_notifications_off else R.drawable.ic_notifications),
                contentDescription = null,
                modifier = Modifier.size(18.dp),
            )
            Text(
                stringResource(if (view.locating) R.string.manage_stop_locating else R.string.manage_find_device),
                modifier = Modifier.padding(start = 8.dp),
            )
        }
    }
}

/**
 * The node this device is the companion radio of, and whether that node is
 * connected to it. A tap opens the node's page; this phone has none.
 */
@Composable
private fun CompanionHostRow(host: MobileCompanionHostRecord, peers: List<PeerSummary>, onOpen: (address: String) -> Unit) {
    val names = rememberDisplayNames()
    // The core reports only a key that reads as one.
    val identity = remember(host) { runCatching { inspectPublicIdentityBytes(host.key) }.getOrNull() } ?: return
    val hint = RecordMapping.hint(identity)
    val peer = if (host.isThisPhone) {
        null
    } else {
        peers.firstOrNull { it.address == identity.canonicalAddress } ?: unrecordedPeer(identity.canonicalAddress, hint)
    }
    SectionHeader(stringResource(R.string.manage_section_companion))
    ReflowingRow(
        headlineContent = {
            Text(
                peer?.let { nodeTitle(it, names) } ?: stringResource(R.string.manage_companion_this_phone),
                maxLines = reflowLines(1),
                overflow = TextOverflow.Ellipsis,
            )
        },
        supportingContent = host.connected?.let { { ConnectionLine(it) } },
        leadingContent = {
            if (peer != null) PeerAvatar(peer, describe = peer.isUnknown) else PeerAvatar(hint, PeerAvatarShape.Circle, describe = false)
        },
        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
        modifier = Modifier
            .then(if (peer != null) Modifier.clickable(role = Role.Button) { onOpen(peer.address) } else Modifier)
            .semantics(mergeDescendants = true) {}
            .testTag(Tags.MANAGE_COMPANION_HOST),
    )
}

/** Connected or Detached, its dot filled or hollow so the two differ by more than color. */
@Composable
private fun ConnectionLine(connected: Boolean) {
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        val dot = if (connected) {
            Modifier.background(UmshColors.fixed.connected, CircleShape)
        } else {
            Modifier.border(1.5.dp, MaterialTheme.colorScheme.outline, CircleShape)
        }
        Box(Modifier.size(8.dp).then(dot))
        Text(
            stringResource(if (connected) R.string.manage_companion_connected else R.string.manage_companion_detached),
            modifier = Modifier.testTag(Tags.MANAGE_COMPANION_HOST_STATE),
        )
    }
}

/** After a confirmed entry: the device is leaving UMSH, and nothing more is asked of it. */
@Composable
private fun DfuEntered() {
    ReflowingRow(
        headlineContent = { Text(stringResource(R.string.manage_dfu_confirmed)) },
        supportingContent = { Text(stringResource(R.string.manage_dfu_leaving)) },
        leadingContent = { Icon(painterResource(R.drawable.ic_check_circle), contentDescription = null) },
        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
        modifier = Modifier.semantics(mergeDescendants = true) {}.testTag(Tags.MANAGE_DFU_ENTERED),
    )
}

/** A category or Neighbors: its icon and title, opening its page on this stack. */
@Composable
private fun NavigationRow(title: String, icon: Int, tag: String, onClick: () -> Unit) {
    ReflowingRow(
        headlineContent = { Text(title) },
        leadingContent = { Icon(painterResource(icon), contentDescription = null) },
        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
        modifier = Modifier.clickable(role = Role.Button, onClick = onClick).testTag(tag),
    )
}
