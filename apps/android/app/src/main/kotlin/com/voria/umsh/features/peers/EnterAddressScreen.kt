package com.voria.umsh.features.peers

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.voria.umsh.R
import com.voria.umsh.app.Tags
import com.voria.umsh.app.runtimeViewModel
import com.voria.umsh.designsystem.DetailPane
import com.voria.umsh.designsystem.UmshScaffold
import com.voria.umsh.designsystem.UmshTopAppBar
import com.voria.umsh.features.groups.GroupKeyText
import com.voria.umsh.features.groups.GroupPreviewSheet
import com.voria.umsh.features.scanner.ScannedCode
import com.voria.umsh.features.scanner.hasCamera

/**
 * Enter address (`add-peer.svg` 1–4), over Add peer: the identity field
 * with Preview. Preview opens the import preview over the page (boards
 * 3–4); a node already saved opens its page instead, and a group link the
 * group's join preview (`qr-scanner.svg` 4). The field's scan button opens
 * the QR scanner ([onScan]; absent without a camera); the code it reads
 * comes back as [scanned], fills the field and is previewed. A [prefill]
 * (a link Add peer's Scan code read) is previewed as the page opens.
 *
 * [onExit] takes Add peer's way out, which closes this page with it.
 */
@Composable
fun EnterAddressScreen(
    prefill: String?,
    onBack: () -> Unit,
    onExit: (AddPeerExit) -> Unit,
    onScan: (() -> Unit)? = null,
    scanned: ScannedCode? = null,
) {
    val viewModel = runtimeViewModel(key = "enter_address") { AddPeerViewModel(RuntimeImportHost(it)) }
    val problem by viewModel.problem.collectAsStateWithLifecycle()
    val preview by viewModel.preview.collectAsStateWithLifecycle()
    val exit by rememberUpdatedState(onExit)
    LaunchedEffect(viewModel) { viewModel.exits.collect { exit(it) } }

    // What was typed is restored after process death, but a group's private key only within this process (§3.8);
    // nothing is read or sent until Preview, or until a prefilled link is previewed once.
    var input by rememberSaveable(stateSaver = GroupKeyText.FieldSaver) { mutableStateOf(prefill.orEmpty()) }
    var prefillPreviewed by rememberSaveable { mutableStateOf(false) }
    LaunchedEffect(prefill) {
        if (prefill != null && !prefillPreviewed) {
            prefillPreviewed = true
            viewModel.preview(prefill)
        }
    }
    val keyboard = LocalSoftwareKeyboardController.current
    val runPreview = {
        keyboard?.hide()
        viewModel.preview(input)
    }
    val currentScan by rememberUpdatedState(scanned)
    LaunchedEffect(scanned?.text) {
        currentScan?.let { code ->
            code.onTaken()
            input = code.text
            viewModel.edited()
            viewModel.preview(code.text)
        }
    }

    DetailPane {
        UmshScaffold(
            topBar = { UmshTopAppBar(stringResource(R.string.meet_enter_address), onBack = onBack) },
            modifier = Modifier.testTag(Tags.ENTER_ADDRESS),
        ) { padding ->
            // At most 600 dp wide, centered, as every page beside the rail (G6).
            Box(Modifier.fillMaxSize().padding(padding), contentAlignment = Alignment.TopCenter) {
                Column(
                    Modifier
                        .widthIn(max = 600.dp)
                        .fillMaxSize()
                        .imePadding()
                        .verticalScroll(rememberScrollState())
                        .padding(top = 8.dp, bottom = 24.dp),
                ) {
                    IdentityField(
                        input = input,
                        problem = problem,
                        onInput = {
                            input = it
                            viewModel.edited()
                        },
                        onGo = runPreview,
                        onScan = onScan?.takeIf { hasCamera() },
                    )
                    FilledTonalButton(
                        onClick = runPreview,
                        enabled = input.isNotBlank(),
                        modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp).testTag(Tags.ADD_PEER_PREVIEW),
                    ) {
                        Text(stringResource(R.string.add_peer_preview))
                    }
                }
            }
        }
    }

    preview?.let { shown -> ImportPreviewSheet(shown, viewModel) }
    val group by viewModel.group.collectAsStateWithLifecycle()
    group?.let { opening ->
        GroupPreviewSheet(
            opening.input,
            opening.opening,
            onDismiss = viewModel::closeGroup,
            onJoined = { address ->
                viewModel.closeGroup()
                exit(AddPeerExit.Conversation(address))
            },
        )
    }
}
