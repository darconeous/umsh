package com.voria.umsh.features.remotemanagement

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.voria.umsh.R
import com.voria.umsh.app.Tags
import com.voria.umsh.app.runtimeViewModel
import com.voria.umsh.core.UlcpDfuMode
import com.voria.umsh.designsystem.AvatarSize
import com.voria.umsh.designsystem.FullScreenDialogScaffold
import com.voria.umsh.designsystem.LeaveGuard
import com.voria.umsh.designsystem.PeerAvatar
import com.voria.umsh.designsystem.labelRes
import com.voria.umsh.designsystem.reasonText
import com.voria.umsh.designsystem.ReflowingRow

/**
 * Enter DFU mode (`manage-device.svg` 9): a full-screen dialog over the
 * shell. The method defaults to Default DFU; BLE DFU adds a line about
 * range. While the device is asked the button is a spinner and nothing
 * else can be changed or closed; a confirmed entry closes the dialog, and
 * a refusal stays under the button with the dialog open. It only enters
 * DFU; nothing here installs firmware.
 */
@Composable
fun DfuDialog(target: ManageTarget, onClose: () -> Unit) {
    val viewModel = runtimeViewModel { DfuViewModel(it, target) }
    val view by viewModel.view.collectAsStateWithLifecycle()
    val peer by viewModel.peer.collectAsStateWithLifecycle()
    val radio by viewModel.radio.collectAsStateWithLifecycle()
    val waiting by viewModel.waiting.collectAsStateWithLifecycle()
    val refusal by viewModel.refusal.collectAsStateWithLifecycle()
    var mode by rememberSaveable { mutableStateOf(UlcpDfuMode.DEFAULT) }
    var choosing by rememberSaveable { mutableStateOf(false) }

    LaunchedEffect(view?.enteredDfu) { if (view?.enteredDfu == true) onClose() }
    // While the device is asked, Back is held, as Close is.
    BackHandler(enabled = waiting) {}
    // And so is a rail selection beside the dialog (`large-screen-pages.svg` 5).
    LeaveGuard(waiting) { answer -> answer(false) }

    FullScreenDialogScaffold(
        title = stringResource(R.string.manage_dfu_title),
        navigationIcon = R.drawable.ic_close,
        navigationDescription = stringResource(R.string.action_close),
        onNavigate = { if (!waiting) onClose() },
        action = null,
        modifier = Modifier.testTag(Tags.MANAGE_DFU_DIALOG),
    ) { padding ->
        Box(Modifier.padding(padding).fillMaxWidth(), contentAlignment = Alignment.TopCenter) {
            Column(
                Modifier.widthIn(max = 600.dp).fillMaxWidth().verticalScroll(rememberScrollState()).padding(bottom = 24.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Row(
                    Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 12.dp).semantics(mergeDescendants = true) {},
                    horizontalArrangement = Arrangement.spacedBy(16.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    peer?.let { PeerAvatar(it, size = AvatarSize.List, describe = false) }
                    Column {
                        Text(deviceName(view, peer, radio), style = MaterialTheme.typography.titleMedium)
                        peer?.let {
                            Text(
                                stringResource(it.role.labelRes),
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }
                ReflowingRow(
                    headlineContent = { Text(stringResource(R.string.manage_dfu_method)) },
                    trailingContent = {
                        Box {
                            TextButton(
                                onClick = { choosing = true },
                                enabled = !waiting,
                                modifier = Modifier.testTag(Tags.MANAGE_DFU_METHOD),
                            ) {
                                Text(stringResource(mode.label), Modifier.weight(1f, fill = false))
                                Icon(painterResource(R.drawable.ic_arrow_drop_down), contentDescription = null)
                            }
                            DropdownMenu(expanded = choosing, onDismissRequest = { choosing = false }) {
                                UlcpDfuMode.entries.forEach { option ->
                                    DropdownMenuItem(
                                        text = { Text(stringResource(option.label)) },
                                        onClick = {
                                            mode = option
                                            choosing = false
                                        },
                                        modifier = Modifier.testTag(Tags.manageDfuMode(option)),
                                    )
                                }
                            }
                        }
                    },
                    colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                )
                Surface(
                    color = MaterialTheme.colorScheme.errorContainer,
                    contentColor = MaterialTheme.colorScheme.onErrorContainer,
                    shape = MaterialTheme.shapes.large,
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp).semantics(mergeDescendants = true) {},
                ) {
                    Row(Modifier.padding(16.dp), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        Icon(painterResource(R.drawable.ic_error), contentDescription = null, modifier = Modifier.size(24.dp))
                        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Text(stringResource(R.string.manage_dfu_warning), style = MaterialTheme.typography.bodyMedium)
                            if (mode == UlcpDfuMode.BLE) {
                                Text(
                                    stringResource(R.string.manage_dfu_ble_range),
                                    style = MaterialTheme.typography.bodyMedium,
                                    modifier = Modifier.testTag(Tags.MANAGE_DFU_BLE_RANGE),
                                )
                            }
                        }
                    }
                }
                Text(
                    stringResource(R.string.manage_dfu_only_enters),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(horizontal = 16.dp),
                )
                val waitingDescription = stringResource(R.string.manage_waiting)
                Button(
                    onClick = { viewModel.enter(mode) },
                    enabled = view != null && !waiting,
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.error,
                        contentColor = MaterialTheme.colorScheme.onError,
                    ),
                    modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp).padding(horizontal = 16.dp).testTag(Tags.MANAGE_DFU_ENTER),
                ) {
                    if (waiting) {
                        CircularProgressIndicator(
                            Modifier.size(20.dp).semantics { stateDescription = waitingDescription },
                            strokeWidth = 2.dp,
                            color = MaterialTheme.colorScheme.onError,
                        )
                    } else {
                        Text(stringResource(R.string.manage_dfu_enter))
                    }
                }
                refusal?.let { problem ->
                    Text(
                        reasonText(ManagementText.problem(problem)),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.error,
                        modifier = Modifier
                            .padding(horizontal = 16.dp)
                            .semantics { liveRegion = LiveRegionMode.Polite }
                            .testTag(Tags.MANAGE_DFU_REFUSAL),
                    )
                }
            }
        }
    }
}

/** Each method's name, as iOS names it. */
private val UlcpDfuMode.label: Int
    get() = when (this) {
        UlcpDfuMode.DEFAULT -> R.string.manage_dfu_default
        UlcpDfuMode.SERIAL -> R.string.manage_dfu_serial
        UlcpDfuMode.UF2 -> R.string.manage_dfu_uf2
        UlcpDfuMode.BLE -> R.string.manage_dfu_ble
    }
