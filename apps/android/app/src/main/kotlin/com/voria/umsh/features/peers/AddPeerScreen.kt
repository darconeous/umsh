package com.voria.umsh.features.peers

import androidx.activity.compose.LocalActivity
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.produceState
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.voria.umsh.R
import com.voria.umsh.app.LocalAppRuntime
import com.voria.umsh.app.Tags
import com.voria.umsh.app.runtimeViewModel
import com.voria.umsh.designsystem.ActionTile
import com.voria.umsh.designsystem.ActionTileRow
import com.voria.umsh.designsystem.DetailPane
import com.voria.umsh.designsystem.LocalCopyNotice
import com.voria.umsh.designsystem.SectionHeader
import com.voria.umsh.designsystem.UmshScaffold
import com.voria.umsh.designsystem.UmshTopAppBar
import com.voria.umsh.features.scanner.ScannedCode
import com.voria.umsh.features.scanner.hasCamera
import com.voria.umsh.features.settings.IdentityQrSheet

/**
 * Add peer (`docs/ux/src/apps/import-discovery-sharing.md`): Meet in
 * person, the radar of nearby devices with Add peer open too
 * ([MeetInPersonSection]), then the other ways in: Scan code, My code and
 * Enter address. The radar shrinks so the other ways stay on screen, down
 * to its smallest; past that the page scrolls. Nothing of Add peer's own
 * ever covers a live radar but My code's sheet, which closes the exchange
 * while it is up ([onCovered]).
 *
 * Scan code opens the QR scanner ([onScan]; absent without a camera), and
 * the code it reads comes back as [scanned] and is routed
 * ([AddPeerScanRoute]): this phone's own code is a brief notice, a node
 * already saved its page ([onExit]), and anything else Enter address,
 * prefilled ([onEnterAddress]), whose preview opens over that page.
 *
 * [onBack] is null beside the Peers list, where there is no Back.
 * [onConnectRadio], under the radar without a radio, is null when there
 * is nowhere to connect one yet.
 */
@Composable
fun AddPeerScreen(
    onBack: (() -> Unit)?,
    onExit: (AddPeerExit) -> Unit,
    onEnterAddress: (prefill: String?) -> Unit,
    onConnectRadio: (() -> Unit)?,
    onCovered: (Boolean) -> Unit,
    onScan: (() -> Unit)? = null,
    scanned: ScannedCode? = null,
) {
    val viewModel = runtimeViewModel { AddPeerViewModel(RuntimeImportHost(it)) }
    val codeShown by viewModel.codeShown.collectAsStateWithLifecycle()
    val exchange = checkNotNull(LocalExchangeHost.current) { "Add peer outside the shell" }
    val exit by rememberUpdatedState(onExit)
    val enterAddress by rememberUpdatedState(onEnterAddress)
    val notices = LocalCopyNotice.current
    val currentScan by rememberUpdatedState(scanned)
    LaunchedEffect(scanned?.text) {
        currentScan?.let { code ->
            code.onTaken()
            when (val route = viewModel.route(code.text)) {
                AddPeerScanRoute.OwnCode -> notices.show(R.string.add_peer_own_code)
                is AddPeerScanRoute.Page -> exit(AddPeerExit.Page(route.address))
                is AddPeerScanRoute.EnterAddress -> enterAddress(route.link)
            }
        }
    }

    DetailPane {
        UmshScaffold(
            topBar = { UmshTopAppBar(stringResource(R.string.add_peer), onBack = onBack) },
            modifier = Modifier.testTag(Tags.ADD_PEER),
        ) { padding ->
            // At most 600 dp wide, centered, as every page beside the rail (G6).
            BoxWithConstraints(Modifier.fillMaxSize().padding(padding), contentAlignment = Alignment.TopCenter) {
                val viewport = maxHeight
                Column(
                    Modifier
                        .widthIn(max = 600.dp)
                        .fillMaxSize()
                        .verticalScroll(rememberScrollState())
                        .padding(bottom = PAGE_BOTTOM),
                ) {
                    MeetInPersonSection(exchange, viewportHeight = viewport - PAGE_BOTTOM, onConnectRadio = onConnectRadio) {
                        OtherWays(
                            onScan = onScan?.takeIf { hasCamera() },
                            onMyCode = { viewModel.showCode(true) },
                            onEnterAddress = { onEnterAddress(null) },
                        )
                    }
                }
            }
        }
    }

    if (codeShown) {
        // My code hides the radar, so the exchange closes while it is up, as any page over it does.
        // A rotation keeps the sheet up, so the cover stays through it rather than opening the meet for a moment.
        val activity = LocalActivity.current
        DisposableEffect(Unit) {
            onCovered(true)
            onDispose { if (activity?.isChangingConfigurations != true) onCovered(false) }
        }
        val runtime = LocalAppRuntime.current
        val identity by runtime.identity.collectAsStateWithLifecycle()
        val link by produceState<String?>(null, runtime) { value = runtime.shareUri().await() }
        IdentityQrSheet(identity, link, onDismiss = { viewModel.showCode(false) })
    }
}

/** Other ways: Scan code (with a camera), My code and Enter address, as tiles. */
@Composable
private fun OtherWays(onScan: (() -> Unit)?, onMyCode: () -> Unit, onEnterAddress: () -> Unit) {
    Column(Modifier.fillMaxWidth()) {
        SectionHeader(stringResource(R.string.meet_other_ways), Modifier.padding(top = 8.dp))
        ActionTileRow(Modifier.padding(horizontal = 16.dp, vertical = 8.dp)) {
            onScan?.let { scan ->
                ActionTile(R.drawable.ic_qr_code_scanner, stringResource(R.string.meet_scan_code), scan, Modifier.testTag(Tags.ADD_PEER_SCAN_CODE))
            }
            ActionTile(R.drawable.ic_qr_code, stringResource(R.string.meet_my_code), onMyCode, Modifier.testTag(Tags.ADD_PEER_MY_CODE))
            ActionTile(R.drawable.ic_keyboard, stringResource(R.string.meet_enter_address), onEnterAddress, Modifier.testTag(Tags.ADD_PEER_ENTER_ADDRESS))
        }
    }
}

/** The room the page leaves under its last tile. */
private val PAGE_BOTTOM = 24.dp
