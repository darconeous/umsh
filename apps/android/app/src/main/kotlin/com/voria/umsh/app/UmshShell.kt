package com.voria.umsh.app

import android.icu.text.NumberFormat
import androidx.activity.compose.LocalActivity
import androidx.compose.animation.EnterExitState
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.statusBars
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.material3.Badge
import androidx.compose.material3.Icon
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.adaptive.ExperimentalMaterial3AdaptiveApi
import androidx.compose.material3.adaptive.layout.rememberPaneExpansionState
import androidx.compose.material3.adaptive.navigation.BackNavigationBehavior
import androidx.compose.material3.adaptive.navigation3.ListDetailSceneStrategy
import androidx.compose.material3.adaptive.navigation3.rememberListDetailSceneStrategy
import androidx.compose.material3.adaptive.navigationsuite.NavigationSuiteItem
import androidx.compose.material3.adaptive.navigationsuite.NavigationSuiteScaffold
import androidx.compose.material3.adaptive.navigationsuite.NavigationSuiteType
import androidx.compose.material3.adaptive.navigationsuite.rememberNavigationSuiteScaffoldState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.snapshotFlow
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.focusTarget
import androidx.compose.ui.layout.boundsInWindow
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.ProcessLifecycleOwner
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.LocalViewModelStoreOwner
import androidx.lifecycle.viewmodel.navigation3.rememberViewModelStoreNavEntryDecorator
import androidx.navigation3.runtime.NavEntryDecorator
import androidx.navigation3.runtime.NavKey
import androidx.navigation3.runtime.entryProvider
import androidx.navigation3.runtime.rememberDecoratedNavEntries
import androidx.navigation3.runtime.rememberSaveableStateHolderNavEntryDecorator
import androidx.navigation3.ui.LocalNavAnimatedContentScope
import androidx.navigation3.ui.NavDisplay
import com.voria.umsh.R
import com.voria.umsh.core.UlcpManageCategory
import com.voria.umsh.designsystem.AppPageForm
import com.voria.umsh.designsystem.CopyNotice
import com.voria.umsh.designsystem.Covered
import com.voria.umsh.designsystem.DataLoadBanner
import com.voria.umsh.designsystem.FailureDialog
import com.voria.umsh.designsystem.LeaveGuards
import com.voria.umsh.designsystem.LocalAppPageForm
import com.voria.umsh.designsystem.LocalCopyNotice
import com.voria.umsh.designsystem.LocalPaneRole
import com.voria.umsh.designsystem.LocalScreenBanner
import com.voria.umsh.designsystem.LocalTopBarRadioControl
import com.voria.umsh.designsystem.NoticeHost
import com.voria.umsh.designsystem.PaneDragHandle
import com.voria.umsh.designsystem.PaneRole
import com.voria.umsh.designsystem.PaneSplit
import com.voria.umsh.designsystem.RadioBannerAction
import com.voria.umsh.designsystem.RadioControl
import com.voria.umsh.designsystem.RadioProblemBanner
import com.voria.umsh.designsystem.TitledPane
import com.voria.umsh.designsystem.isLargeDialogWindow
import com.voria.umsh.designsystem.isRailLayout
import com.voria.umsh.designsystem.isTwoPaneLayout
import com.voria.umsh.designsystem.paneDirective
import com.voria.umsh.features.groups.GroupCreateScreen
import com.voria.umsh.features.groups.GroupJoinScreen
import com.voria.umsh.features.groups.GroupKeyText
import com.voria.umsh.features.groups.GroupPageScreen
import com.voria.umsh.features.groups.GroupsScreen
import com.voria.umsh.features.conversations.ConversationInfoScreen
import com.voria.umsh.features.conversations.ConversationsScreen
import com.voria.umsh.features.conversations.MessageDetailsScreen
import com.voria.umsh.features.conversations.NoConversationSelected
import com.voria.umsh.features.conversations.RequestThreadScreen
import com.voria.umsh.features.conversations.RequestsScreen
import com.voria.umsh.features.conversations.ThreadScreen
import com.voria.umsh.features.devicesetup.DeviceSetupScreen
import com.voria.umsh.features.map.MapScreen
import com.voria.umsh.features.map.PlacePickerScreen
import com.voria.umsh.features.peers.AddPeerExit
import com.voria.umsh.features.peers.AddPeerScreen
import com.voria.umsh.features.peers.EnterAddressScreen
import com.voria.umsh.features.peers.DiscoverScreen
import com.voria.umsh.features.peers.ExchangeScreen
import com.voria.umsh.features.peers.LinkImportSheet
import com.voria.umsh.features.peers.LocalExchangeHost
import com.voria.umsh.features.peers.NeighborsScreen
import com.voria.umsh.features.peers.PfsSessionScreen
import com.voria.umsh.features.peers.NoPeerSelected
import com.voria.umsh.features.peers.PeerPageScreen
import com.voria.umsh.features.peers.PeersScreen
import com.voria.umsh.features.peers.RouteScreen
import com.voria.umsh.features.peers.RuntimeExchangeHost
import com.voria.umsh.features.peers.manualpath.ManualPathScreen
import com.voria.umsh.features.peers.nodepicker.NodePickerRequest
import com.voria.umsh.features.peers.nodepicker.NodePickerScreen
import com.voria.umsh.features.radio.RadioDetailScreen
import com.voria.umsh.features.radio.RadioPickerScreen
import com.voria.umsh.features.regions.RegionSuggestionScreen
import com.voria.umsh.features.regions.RegionsOutcome
import com.voria.umsh.features.remotemanagement.CategoryLinks
import com.voria.umsh.features.remotemanagement.DfuDialog
import com.voria.umsh.features.remotemanagement.ManageCategoryScreen
import com.voria.umsh.features.remotemanagement.ManageDeviceScreen
import com.voria.umsh.features.remotemanagement.TimeZoneListScreen
import com.voria.umsh.features.remotemanagement.ValueFormats
import com.voria.umsh.features.remotemanagement.WifiNetworkDialog
import com.voria.umsh.features.scanner.ScannedCode
import com.voria.umsh.features.scanner.ScannerScreen
import com.voria.umsh.features.settings.AboutScreen
import com.voria.umsh.features.settings.DiagnosticsScreen
import com.voria.umsh.features.settings.LicensesScreen
import com.voria.umsh.features.settings.NotificationsSettingsScreen
import com.voria.umsh.features.settings.RoutingScreen
import com.voria.umsh.features.settings.SettingsRow
import com.voria.umsh.features.settings.SettingsScreen
import com.voria.umsh.features.settings.StorageScreen
import com.voria.umsh.features.settings.YourIdentityScreen
import com.voria.umsh.services.mobilecore.AppLog
import com.voria.umsh.services.permissions.rememberBluetoothEnabler
import com.voria.umsh.services.permissions.rememberNearbyDevicesAsker
import com.voria.umsh.services.radio.RadioBanner
import java.time.Instant
import kotlin.coroutines.cancellation.CancellationException
import kotlin.coroutines.resume
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.filter
import kotlinx.coroutines.flow.filterIsInstance
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.mapNotNull
import kotlinx.coroutines.flow.merge
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withTimeoutOrNull

/**
 * The app shell (`navigation.svg`, `list-detail.svg`): the navigation bar
 * below 600 dp, the collapsed wide rail with the radio control in its
 * header from 600 dp, and list beside detail for Conversations, Peers and
 * Settings from 840 dp. One back stack per destination; the problem banner
 * under the top app bar on a phone, above both panes beside the rail.
 *
 * Above it, the app-level stack: pages that belong to no destination, such
 * as Radio Detail from the radio control. They never change the selected
 * destination, and Back (with its predictive preview) returns to the shell
 * as it was left. Under 600 dp they open over the whole window; from 600 dp
 * in the content area beside the rail, and on a large window the short
 * forms in the dialog surface ([AppStackSceneStrategy], D22, D23).
 */
@Composable
fun UmshShell(shell: ShellState = rememberShellState()) {
    val host = LocalAppCoreHost.current
    val runtime = LocalAppRuntime.current
    val exchange = LocalExchangeHost.current ?: remember(runtime) { RuntimeExchangeHost(runtime) }
    val viewModel = runtimeViewModel {
        val started = ProcessLifecycleOwner.get().lifecycle.currentStateFlow.map { it.isAtLeast(Lifecycle.State.STARTED) }
        ShellViewModel(it, host.bluetooth, host.preferences.radioRegistry.bound, started, exchange)
    }
    // A conversation removed, from its row or anywhere else: its thread
    // closes. A peer removed or erased: every page about it closes, wherever
    // it is. Read from the runtime's state itself, never a copy derived from
    // it or held in composition: a page opened once a command's lists were
    // read (a link's node, a conversation just started) is never closed by
    // an older list arriving after it.
    LaunchedEffect(runtime, shell) {
        runtime.appState.collect { state ->
            if (state == null) return@collect
            shell.closeThreadsNotIn(state.conversations.mapTo(HashSet()) { it.address })
            shell.closePeerPagesNotIn(state.peers.mapTo(HashSet()) { it.address })
            shell.closeGroupPagesNotIn(state.groups.filter { it.joinedPhone }.mapTo(HashSet()) { it.id })
        }
    }
    // Another radio held, or none: management pages on the one before
    // close. The host's record, not the core's report, which is null while
    // the same radio is still attaching (a restored page stays).
    LaunchedEffect(runtime, shell) {
        runtime.heldRadio.filterIsInstance<HeldRadio.Held>().map { it.linkId }.distinctUntilChanged()
            .collect(shell::closeRadioManagementNotFor)
    }
    // The setup flow's device: with none held (let go, or a key restored
    // after process death) every page naming it closes; while one is held,
    // it hears whether Manage device over it is on the stack.
    LaunchedEffect(runtime, shell) {
        combine(runtime.setupDevice, snapshotFlow { shell.showsSetupManagement }) { device, shown -> device to shown }
            .collect { (device, shown) ->
                if (device == null) shell.closeSetupPages() else device.managementShown.value = shown
            }
    }
    // A page gone, however it went: its picker closes and what waited for
    // it is dropped.
    LaunchedEffect(shell) {
        snapshotFlow { shell.holdsOrphanedResults }.collect { if (it) shell.closeOrphanedResults() }
    }
    // The page on screen decides whether the exchange is open (an app-level
    // page over Add peer hides it), and the exchange page comes and goes
    // with the exchange over the Add peer shown: in one pass, so leaving the
    // page backs out before the page is followed again.
    LaunchedEffect(shell, viewModel) {
        combine(viewModel.meetStep, snapshotFlow { shell.shownTop }) { _, top -> top }.collect { top ->
            viewModel.topPageChanged(top)
            shell.followMeet(viewModel.currentMeetStep())
        }
    }
    // A notification's or shortcut's tap (that conversation, above its
    // list, or the radio notification's Radio Detail) and opened links, in
    // the order they arrived. One left unopened by a recreation is opened
    // by the next shell.
    val requests = LocalOpenRequests.current
    val twoPane by rememberUpdatedState(isTwoPaneLayout())
    LaunchedEffect(requests) {
        requests.pending.collect { pending ->
            val request = pending.firstOrNull() ?: return@collect
            when (request) {
                is OpenRequest.Conversation -> shell.openConversation(request.address)
                OpenRequest.RadioDetail -> shell.openRadioDetail()
                OpenRequest.MessageRequests -> shell.openMessageRequests()
                is OpenRequest.Peer -> openPeerRequest(runtime, shell, request.address)
                is OpenRequest.Link -> openLink(runtime, shell, viewModel, request) { twoPane }
            }
            requests.done(request)
        }
    }
    val activity = LocalActivity.current
    // Close or Back on an app-level page: back to the shell as it was left,
    // or, for a page another app's link opened, back to that app (D7).
    // Beside that app (split screen, a desktop window) it is already in
    // view: the page closes to the shell, and the app keeps its place.
    val closeAppPage: () -> Unit = remember(shell, activity) {
        {
            val leaving = shell.closingLeavesApp && activity?.isInMultiWindowMode != true
            shell.popAppPage()
            if (leaving) activity?.moveTaskToBack(true)
        }
    }
    // Left by any other way (Home, Recents, another app, the screen off):
    // whatever brings the app back, a link's page no longer leads out of it.
    LifecycleEventEffect(Lifecycle.Event.ON_STOP) {
        if (activity?.isChangingConfigurations != true) {
            shell.appLeft()
            viewModel.appLeft()
        }
    }

    val snackbars = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()

    // From 600 dp the pages above the shell draw beside the rail, and on a
    // large window the short forms in the dialog surface (D22, D23).
    val contentArea = remember { ContentArea() }
    val guards = remember { LeaveGuards() }
    val besideRail = isRailLayout()
    val surfaces = isLargeDialogWindow()
    val appStackLayer = remember { AppStackLayerState(contentArea, guards) }
    val appStackStrategy = remember(besideRail, surfaces) { AppStackSceneStrategy(besideRail, surfaces, appStackLayer) }
    // A rail selection beside pages above the shell closes them first,
    // through their guards, then shows the destination as it was left
    // (`large-screen-pages.svg` 7). One at a time: a second waits for none.
    val closing = remember { ClosingForRail() }
    val selectDestination: (Destination) -> Unit = { destination ->
        if (shell.appStack.size <= 1) {
            shell.select(destination)
        } else if (closing.job?.isActive != true) {
            closing.job = scope.launch {
                if (closeAppPagesThroughGuards(shell, guards) && destination != shell.selected) shell.select(destination)
            }
        }
    }

    // The radio control for a full-screen dialog above the shell, as the shell's own bars draw it.
    val radioControl: @Composable () -> Unit = remember(viewModel, shell) { { AppStackRadioControl(viewModel, shell) } }

    val resources = LocalResources.current
    val copyNotice = remember(snackbars, resources) {
        CopyNotice { message -> scope.launch { snackbars.showSnackbar(resources.getString(message)) } }
    }

    CompositionLocalProvider(
        // The store the shell is drawn in: pages drawn in two places share it.
        LocalShellViewModelStoreOwner provides checkNotNull(LocalViewModelStoreOwner.current),
        LocalCopyNotice provides copyNotice,
        LocalExchangeHost provides exchange,
    ) {
        NavDisplay(
            backStack = shell.appStack,
            onBack = closeAppPage,
            entryDecorators = rememberAppStackDecorators(),
            sceneStrategies = listOf(appStackStrategy),
            modifier = Modifier.testTag(Tags.APP_NAV_DISPLAY),
            entryProvider = entryProvider {
                entry<UmshKey.Shell> { ShellScaffold(shell, viewModel, snackbars, contentArea, onSelect = selectDestination) }
                entry<UmshKey.RadioDetail> {
                    // Full width above the shell: no radio control in its bar
                    // (it is what opened the page), and no banner (the page
                    // states the radio's problem itself).
                    AppPage {
                        RadioDetailScreen(
                            onBack = { shell.popAppPage() },
                            onGone = shell::closeRadioDetail,
                            onChooseRadio = shell::openRadioPicker,
                            onOpenPeer = { shell.openPeer(it, destination = null) },
                            onOpenManage = { shell.openManageDevice(it, destination = null) },
                        )
                    }
                }
                entry<UmshKey.PeerPage> { key ->
                    // Above the shell, over Radio Detail or opened from a link.
                    // Over Radio Detail, as Radio Detail: no radio control or
                    // banner. A link's page has Close and the radio control
                    // (`peer-page.svg` 5): it may be all of the app shown.
                    AppPage(radioControl.takeIf { key.link != null }) {
                        PeerPageScreen(
                            key.address,
                            onBack = closeAppPage,
                            onConversation = { shell.openConversationFrom(key, it) },
                            onOpenRoute = { shell.openRoute(key) },
                            onOpenNeighbors = { shell.openNeighbors(key) },
                            onOpenPfs = { shell.openPfs(key) },
                            onOpenPeer = { shell.openPeer(it, destination = null) },
                            onOpenManage = { shell.openManageDevice(it, destination = null) },
                            onShowOnMap = shell::showOnMap,
                            closes = key.link != null,
                        )
                    }
                }
                entry<UmshKey.Route> { key ->
                    AppPage {
                        RouteScreen(
                            key.address,
                            onBack = { shell.popAppPage() },
                            onOpenPeer = { shell.openPeer(it.address, destination = null) },
                            onAskNear = { shell.openDiscover(key) },
                            onEdit = { shell.openManualPath(key.address) },
                        )
                    }
                }
                entry<UmshKey.PfsSession> { key ->
                    AppPage {
                        PfsSessionScreen(key.address, onBack = { shell.popAppPage() })
                    }
                }
                entry<UmshKey.Neighbors> { key ->
                    AppPage {
                        NeighborsScreen(
                            key.address,
                            onBack = { shell.popAppPage() },
                            onOpenPeer = { shell.openPeer(it, destination = null) },
                            onShowOnMap = shell::showOnMap,
                        )
                    }
                }
                entry<UmshKey.Discover> { key ->
                    AppPage {
                        DiscoverScreen(
                            key.vantagePeer,
                            onBack = { shell.popAppPage() },
                            onOpenPeer = { shell.openPeer(it, destination = null) },
                        )
                    }
                }
                entry<UmshKey.ManageDevice> { key ->
                    AppPage {
                        ManageDeviceScreen(
                            key.target,
                            onBack = { shell.popAppPage() },
                            onOpenCategory = { shell.openManageCategory(key, it) },
                            onOpenNeighbors = { shell.openNeighbors(key) },
                            onOpenPeer = { shell.openPeer(it, key.destination) },
                            onEnterDfu = { shell.openManageDfu(key.target) },
                        )
                    }
                }
                entry<UmshKey.ManageCategory> { key ->
                    AppPage { ManageCategoryScreen(key.target, key.category, onBack = { shell.popAppPage() }, links = shell.categoryLinks(key)) }
                }
                entry<UmshKey.ManageMeshCore> { key ->
                    AppPage {
                        ManageCategoryScreen(key.target, UlcpManageCategory.REPEATER, onBack = { shell.popAppPage() }, meshCore = true)
                    }
                }
                entry<UmshKey.RegionSuggestion>(metadata = dialogSurface()) { key ->
                    // A full-screen dialog above the shell, with the radio control; no banner.
                    AppPage(radioControl) { RegionSuggestion(shell, key) }
                }
                entry<UmshKey.ManageTimeZones> { key ->
                    AppPage {
                        TimeZoneListScreen(key.rule, onBack = { shell.popAppPage() }, onChosen = { shell.deliverZone(key, it) })
                    }
                }
                entry<UmshKey.PlacePicker> { key ->
                    // A full-screen dialog above the shell, with the radio control; no banner.
                    AppPage(radioControl) {
                        PlacePickerScreen(
                            key.latitude,
                            key.longitude,
                            key.precision,
                            onClose = { shell.popAppPage() },
                            onChosen = { latitude, longitude, precision -> shell.deliverPlace(key, latitude, longitude, precision) },
                        )
                    }
                }
                entry<UmshKey.NodePicker>(metadata = dialogSurface()) { key ->
                    // A full-screen dialog above the shell, with the radio control; no banner.
                    AppPage(radioControl) {
                        NodePickerScreen(
                            title = stringResource(key.use.title),
                            request = remember(key) { NodePickerRequest(key.chosen.toSet(), key.excluded.toSet(), key.limit, key.use.startingFilter) },
                            onClose = { shell.popAppPage() },
                            onAdd = { shell.deliverNodes(key, it) },
                            onScan = { shell.openScanner(ScanTarget.NodePickerField, Destination.Peers) },
                            scanned = shell.scanned(ScanTarget.NodePickerField, Destination.Peers),
                        )
                    }
                }
                entry<UmshKey.ManageDfu> { key ->
                    // A full-screen dialog above the shell, wherever Manage device is.
                    AppPage { DfuDialog(key.target, onClose = { shell.popAppPage() }) }
                }
                entry<UmshKey.ManageWifiNetwork>(metadata = dialogSurface()) { key ->
                    // A full-screen dialog above the shell, wherever the Wi-Fi page is.
                    AppPage {
                        WifiNetworkDialog(key.target, ValueFormats.octets(key.ssid), key.kind, key.offered, onClose = { shell.popAppPage() })
                    }
                }
                entry<UmshKey.ManualPath> { key ->
                    // A full-screen dialog above the shell: Save and the radio control share its bar; no banner.
                    AppPage(radioControl) {
                        ManualPathScreen(key.address, onClose = { shell.popAppPage() })
                    }
                }
                entry<UmshKey.GroupJoin>(metadata = dialogSurface()) { key ->
                    // A full-screen dialog above the shell: Join and the radio control share its bar; no banner.
                    AppPage(radioControl) {
                        GroupJoinScreen(
                            input = key.input?.let(GroupKeyText::open),
                            forChat = key.forChat,
                            onClose = { shell.popAppPage() },
                            onJoined = { shell.leaveGroupJoin(key, it.conversationAddress) },
                            onScan = { shell.openScanner(ScanTarget.JoinGroupField, Destination.Settings) },
                            scanned = shell.scanned(ScanTarget.JoinGroupField, Destination.Settings),
                        )
                    }
                }
                entry<UmshKey.GroupCreate>(metadata = dialogSurface()) {
                    AppPage(radioControl) {
                        GroupCreateScreen(onClose = { shell.popAppPage() }, onCreated = shell::leaveGroupCreate)
                    }
                }
                entry<UmshKey.Scanner> { key ->
                    // Full screen above the shell; a code it takes goes back to where the scan began.
                    AppPage {
                        ScannerScreen(
                            onClose = { shell.popAppPage() },
                            onScanned = { shell.deliverScan(key, it) },
                            nodesOnly = key.target == ScanTarget.NodePickerField,
                        )
                    }
                }
                entry<UmshKey.DeviceSetup> {
                    // A full-screen flow above the shell, with the radio control; no banner.
                    AppPage(radioControl) {
                        val waiting = shell.result(SETUP_FORM_ORIGIN)
                        DeviceSetupScreen(
                            onClose = { shell.popAppPage() },
                            onOpenManagement = shell::openSetupManagement,
                            onOpenRegions = shell::openSetupRegionSuggestion,
                            onOpenNodePicker = { shell.openNodePicker(SETUP_FORM_ORIGIN, NodePickerUse.DeviceAdministrators, it) },
                            regions = (waiting as? PendingResult.Regions)?.outcome,
                            administrators = (waiting as? PendingResult.Nodes)?.addresses,
                            takeResult = { shell.takeResult(SETUP_FORM_ORIGIN) },
                        )
                    }
                }
                entry<UmshKey.RadioPicker>(metadata = dialogSurface()) {
                    // Full width above the shell and whatever opened it, as Radio Detail;
                    // on a large window, in the dialog surface over it (`large-screen-pages.svg` 3).
                    AppPage {
                        RadioPickerScreen(onBack = { shell.popAppPage() }, onChosen = shell::closeRadioPicker)
                    }
                }
            },
        )
        // An opened link that names no node: the import sheet over whatever shows.
        val linkImport by viewModel.linkImport.collectAsStateWithLifecycle()
        LinkImportSheet(
            linkImport?.uri,
            opening = linkImport?.opening ?: 0L,
            onDismiss = viewModel::closeLinkImport,
            onExit = { exit ->
                when (exit) {
                    is AddPeerExit.Page -> shell.openLinkedPeer(exit.address, viewModel.linkImport.value?.origin ?: LinkOrigin.InApp)
                    is AddPeerExit.Conversation -> shell.openConversation(exit.address)
                    AddPeerExit.OwnIdentity -> shell.openOwnIdentity(twoPane)
                }
            },
            onGroup = shell::openGroupLink,
        )
        val linkFailure by viewModel.linkFailure.collectAsStateWithLifecycle()
        linkFailure?.let { error ->
            FailureDialog(
                stringResource(R.string.link_not_opened_title),
                stringResource(R.string.link_not_opened_body),
                error,
                onDismiss = { viewModel.linkFailed(null) },
            )
        }
    }
}

/**
 * An opened `umsh:` link, from another app or a message, by one route
 * (product-structure, "Deep links"): a node opens its page above whatever
 * shows, recorded unsaved when this phone has no row for it; this phone's
 * own link opens Your identity; a link that names no node opens the import
 * sheet with what is wrong with it; a group link opens Join group over
 * Settings › Groups.
 */
private suspend fun openLink(runtime: AppRuntime, shell: ShellState, viewModel: ShellViewModel, link: OpenRequest.Link, twoPane: () -> Boolean) {
    viewModel.closeLinkImport()
    when (val target = LinkRoute.target(link.uri, runtime.identity.value.address)) {
        is LinkTarget.Group -> shell.openGroupLink(target.uri)
        is LinkTarget.Unreadable -> viewModel.showLinkImport(target.uri, link.origin)
        LinkTarget.OwnIdentity -> shell.openOwnIdentity(twoPane())
        is LinkTarget.Node -> try {
            when (val address = runtime.recordLinkPeer(target.uri).await()) {
                null -> shell.openOwnIdentity(twoPane())
                else -> shell.openLinkedPeer(address, link.origin)
            }
        } catch (error: CancellationException) {
            throw error
        } catch (error: Exception) {
            AppLog.w("umsh.shell", "link not opened: ${error.javaClass.simpleName}")
            viewModel.linkFailed(error)
        }
    }
}

/**
 * A notification about a node (product-structure, "Notification taps"):
 * one that sends text opens its conversation, started if there is none;
 * any other opens its page on Peers. A node not read yet is waited for
 * briefly; one that never appears (deleted since) opens nothing.
 */
private suspend fun openPeerRequest(runtime: AppRuntime, shell: ShellState, address: String) {
    val peer = withTimeoutOrNull(PEER_REQUEST_WAIT_MS) {
        runtime.appState.mapNotNull { state -> state?.peers?.firstOrNull { it.address == address } }.first()
    }
    when {
        peer == null -> AppLog.w("umsh.shell", "notified peer not stored")
        peer.offersTextMessages -> try {
            shell.openConversation(runtime.startConversation(address).await())
        } catch (error: CancellationException) {
            throw error
        } catch (error: Exception) {
            AppLog.w("umsh.shell", "notified peer's conversation not opened: ${error.javaClass.simpleName}")
            shell.showPeer(address)
        }
        else -> shell.showPeer(address)
    }
}

/** The rail selection closing the pages above the shell, while it runs. */
private class ClosingForRail {
    var job: Job? = null
}

/**
 * Closes the pages above the shell from the top, each once its guard lets
 * it go (a page with edits asks; DFU waiting and Set up writing refuse),
 * so a rail selection leaves them as Back would. False when one stayed.
 */
private suspend fun closeAppPagesThroughGuards(shell: ShellState, guards: LeaveGuards): Boolean {
    while (shell.appStack.size > 1) {
        val top = shell.appStack.last()
        val asked = flow { emit(suspendCancellableCoroutine { waiting -> guards.askTopmost { if (waiting.isActive) waiting.resume(it) } }) }
        // A page closed some other way while it asks (its radio let go, say) ends the selection.
        val gone = snapshotFlow { shell.appStack.lastOrNull() }.filter { it != top }.map { false }
        val leave = merge(asked, gone).first()
        if (!leave || shell.appStack.lastOrNull() != top) return false
        shell.popAppPage()
        // The page beneath is drawn, and its guard set, before it is asked.
        repeat(2) { withFrameNanos {} }
    }
    return true
}

/**
 * A page above the shell: no banner, the radio control only when given
 * (a full-screen dialog's bar), and notices of its own, since the shell's
 * snackbar host is not drawn beneath it.
 */
@Composable
private fun AppPage(radioControl: (@Composable () -> Unit)? = null, content: @Composable () -> Unit) {
    // Beside the rail, the rail header's control is the only one (`large-screen-dialogs.svg` 1).
    val shown = radioControl.takeIf { LocalAppPageForm.current == AppPageForm.Window }
    CompositionLocalProvider(LocalTopBarRadioControl provides shown, LocalScreenBanner provides null) {
        NoticeHost(content)
    }
}

/** The radio control drawn above the shell: Radio Detail when a radio is held, else Choose a radio. */
@Composable
private fun AppStackRadioControl(viewModel: ShellViewModel, shell: ShellState) {
    val shown by viewModel.radio.collectAsStateWithLifecycle()
    val now by viewModel.now.collectAsStateWithLifecycle()
    val showDetails: (() -> Unit)? = when {
        shown.radio != null -> shell::openRadioDetail
        shown.known -> shell::openRadioPicker
        else -> null
    }
    RadioControl(shown.radio, now, known = shown.known, onShowDetails = showDetails)
}

/** How long a notification tap waits for its node to be read. */
private const val PEER_REQUEST_WAIT_MS = 5_000L

/**
 * What each page above the shell is wrapped in: its saved state, and
 * ViewModels of its own, cleared when it is popped, so two pages of one
 * kind (two peers opened from links) never share one. Pages drawn in two
 * places that must share a ViewModel name the shell's store
 * ([LocalShellViewModelStoreOwner]) themselves.
 */
@Composable
internal fun rememberAppStackDecorators(): List<NavEntryDecorator<NavKey>> = listOf(
    rememberSaveableStateHolderNavEntryDecorator(),
    rememberViewModelStoreNavEntryDecorator(),
    remember { paneTitleDecorator() },
)

/** The navigation suite around the destinations, with the radio control and the banners. */
@Composable
private fun ShellScaffold(
    shell: ShellState,
    viewModel: ShellViewModel,
    snackbars: SnackbarHostState,
    contentArea: ContentArea,
    onSelect: (Destination) -> Unit,
) {
    val shown by viewModel.radio.collectAsStateWithLifecycle()
    val now by viewModel.now.collectAsStateWithLifecycle()
    val radioBanner by viewModel.radioBanner.collectAsStateWithLifecycle()
    val dataLoadFailed by viewModel.dataLoadFailed.collectAsStateWithLifecycle()
    val unread by viewModel.unreadConversations.collectAsStateWithLifecycle()

    val rail = isRailLayout()
    // A thread owns the bottom of a phone's screen: its composer, over the IME.
    // A message's details, opened from it, stay in the thread's flow.
    val barHidden = !rail && (shell.top is UmshKey.Thread || shell.top is UmshKey.RequestThread || shell.top is UmshKey.MessageDetails || shell.top is UmshKey.ConversationInfo)
    val suiteState = rememberNavigationSuiteScaffoldState()
    LaunchedEffect(barHidden) { if (barHidden) suiteState.hide() else suiteState.show() }

    // A radio held: its page. None set up: Choose a radio (D20). Not yet known: nothing.
    val showDetails: (() -> Unit)? = when {
        shown.radio != null -> shell::openRadioDetail
        shown.known -> shell::openRadioPicker
        else -> null
    }
    val radioControl: @Composable () -> Unit = {
        RadioControl(shown.radio, now, known = shown.known, onShowDetails = showDetails)
    }
    val preferences = LocalAppCoreHost.current.preferences
    val allowNearby = rememberNearbyDevicesAsker(preferences)
    val turnOnBluetooth = rememberBluetoothEnabler(preferences)
    val onBannerAction: (RadioBannerAction) -> Unit = { action ->
        when (action) {
            RadioBannerAction.ChooseRadio -> shell.openRadioPicker()
            RadioBannerAction.Details -> shell.openRadioDetail()
            RadioBannerAction.TurnOn -> turnOnBluetooth()
            RadioBannerAction.Allow -> allowNearby()
        }
    }
    val banner: (@Composable () -> Unit)? = if (dataLoadFailed || radioBanner != null) {
        { BannerSlot(dataLoadFailed, radioBanner, now, onRetry = viewModel::retryLoad, onRadioAction = onBannerAction) }
    } else {
        null
    }

    NavigationSuiteScaffold(
        navigationItems = {
            Destination.entries.forEach { destination ->
                val selected = destination == shell.selected
                NavigationSuiteItem(
                    selected = selected,
                    onClick = { onSelect(destination) },
                    icon = {
                        Icon(
                            painterResource(if (selected) destination.selectedIcon else destination.icon),
                            contentDescription = null,
                        )
                    },
                    // One line: four items at 320 dp leave "Conversations" too
                    // little room, and a wrapped label breaks mid-word.
                    label = { Text(stringResource(destination.label), maxLines = 1, overflow = TextOverflow.Ellipsis) },
                    badge = if (destination == Destination.Conversations && unread > 0) {
                        { UnreadBadge(unread) }
                    } else {
                        null
                    },
                    modifier = Modifier.testTag(destination.tag),
                )
            }
        },
        navigationSuiteType = if (rail) NavigationSuiteType.WideNavigationRailCollapsed else NavigationSuiteType.NavigationBar,
        state = suiteState,
        primaryActionContent = {
            if (rail) Box(Modifier.testTag(Tags.RAIL_HEADER)) { radioControl() }
        },
        modifier = Modifier.testTag(Tags.SHELL),
    ) {
        CompositionLocalProvider(
            LocalTopBarRadioControl provides if (rail) null else radioControl,
            LocalScreenBanner provides if (rail) null else banner,
        ) {
            // Beside the rail, the pages above the shell draw over this area,
            // and what they cover is neither read, focused nor sent Back (D23).
            val covered = rail && shell.appStack.size > 1
            Covered(
                covered,
                Modifier
                    .fillMaxSize()
                    .then(if (rail) Modifier.onGloballyPositioned { contentArea.bounds = it.boundsInWindow() } else Modifier),
            ) {
                Box(Modifier.fillMaxSize().testTag(Tags.SHELL_CONTENT)) {
                    Column(Modifier.fillMaxSize()) {
                        var below: Modifier = Modifier
                        if (rail && banner != null) {
                            // Beside the rail the banner spans the content area, above
                            // both panes, under the status bar.
                            Box(Modifier.windowInsetsPadding(WindowInsets.statusBars)) { banner() }
                            below = Modifier.consumeWindowInsets(WindowInsets.statusBars)
                        }
                        Box(below.weight(1f)) { Destinations(shell, viewModel) }
                    }
                    SnackbarHost(snackbars, Modifier.align(Alignment.BottomCenter))
                }
            }
        }
    }
}

/** The shell's banners: the data-load failure above the radio's problem. */
@Composable
internal fun BannerSlot(
    dataLoadFailed: Boolean,
    radioBanner: RadioBanner?,
    now: Instant,
    onRetry: () -> Unit,
    onRadioAction: ((RadioBannerAction) -> Unit)? = null,
) {
    Column(Modifier.testTag(Tags.BANNER_SLOT)) {
        if (dataLoadFailed) DataLoadBanner(onRetry = onRetry)
        radioBanner?.let { RadioProblemBanner(it, now, onAction = onRadioAction) }
    }
}

@Composable
private fun UnreadBadge(count: Int) {
    val description = pluralStringResource(R.plurals.nav_unread_conversations, count, count)
    val locale = LocalConfiguration.current.locales[0]
    Badge(Modifier.semantics { contentDescription = description }.testTag(Tags.NAV_UNREAD_BADGE)) {
        Text(NumberFormat.getIntegerInstance(locale).format(count.toLong()))
    }
}

/**
 * The shown destination's back stack, with Conversations' beneath it: Back
 * at the root of Peers, Map or Settings is a pop onto Conversations, so the
 * system's predictive gesture previews Conversations as it was left.
 *
 * Every destination's stack is decorated, shown or not, so each keeps its
 * pages' saved state and ViewModels while another is shown; a page popped
 * from its own stack loses them. They all go with the shell.
 */
@OptIn(ExperimentalMaterial3AdaptiveApi::class)
@Composable
private fun Destinations(shell: ShellState, viewModel: ShellViewModel) {
    val owner = checkNotNull(LocalViewModelStoreOwner.current)
    val twoPane = isTwoPaneLayout()
    // Back pops one page, as the shell's own back does. The library's default
    // pops until the panes change, which beside a list they never do: Back
    // from a message's details, or a page above them, left the app.
    // A hinge down the window sets the split itself (D25): no handle, and
    // the panes keep to either side of it. Otherwise the handle's three
    // stops (D20), kept across recreation by the library.
    val directive = paneDirective()
    val hinged = directive.excludedBounds.isNotEmpty()
    val expansion = rememberPaneExpansionState(anchors = PaneSplit.anchors)
    val strategy = rememberListDetailSceneStrategy<NavKey>(
        backNavigationBehavior = BackNavigationBehavior.PopLatest,
        directive = directive,
        paneExpansionDragHandle = if (twoPane && !hinged) ({ state -> PaneDragHandle(state) }) else null,
        paneExpansionState = expansion.takeIf { twoPane && !hinged },
    )
    // Each destination's panes carry its own scene key: list-detail pairs a
    // list with the details after it only within one destination, never a
    // Settings list with a Conversations placeholder beneath it.
    val provider = entryProvider<NavKey> {
        entry<UmshKey.ConversationsRoot>(
            metadata = listPane(Destination.Conversations) { NoConversationSelected() },
        ) {
            val conversations = shell.stacks.getValue(Destination.Conversations)
            ConversationsScreen(
                current = shell.isShown(Destination.Conversations, UmshKey.ConversationsRoot, twoPane),
                // Beside the list, the open conversation's row is highlighted, under
                // whatever was opened from it too (a message's details, a peer page).
                selected = if (twoPane) {
                    conversations.filterIsInstance<UmshKey.Thread>().lastOrNull()?.address
                } else {
                    null
                },
                onOpen = { address -> shell.openDetail(Destination.Conversations, UmshKey.Thread(address)) },
                onOpenRequests = { shell.openDetail(Destination.Conversations, UmshKey.MessageRequests) },
                onNewMessage = { shell.openAddPeer(Destination.Conversations) },
                reselects = shell.reselectCount(Destination.Conversations),
                onJoinGroup = { shell.openGroupJoin(forChat = true) },
                onScan = { shell.openScanner(ScanTarget.Root, Destination.Conversations) },
                scanned = shell.scanned(ScanTarget.Root, Destination.Conversations),
                onScannedExit = { exit ->
                    when (exit) {
                        // On this stack, as Add peer opened from New message leaves for a page (D11).
                        is AddPeerExit.Page -> shell.openDetail(Destination.Conversations, UmshKey.PeerPage(exit.address, Destination.Conversations))
                        is AddPeerExit.Conversation -> shell.openConversation(exit.address)
                        AddPeerExit.OwnIdentity -> shell.openOwnIdentity(twoPane)
                    }
                },
            )
        }
        entry<UmshKey.Thread>(metadata = detailPane(Destination.Conversations)) { key ->
            val requests = LocalOpenRequests.current
            ThreadScreen(
                key,
                current = shell.isShown(Destination.Conversations, key, twoPane),
                onBack = if (twoPane) null else ({ shell.pop() }),
                onLeave = { shell.closeThread(key) },
                onOpenDetails = { ref -> shell.push(Destination.Conversations, UmshKey.MessageDetails(key.address, ref.sessionId, ref.handle)) },
                onOpenPeer = { shell.openPeer(it, Destination.Conversations) },
                onOpenInfo = { shell.openConversationInfo(key.address) },
                onOpenRadio = shell::openRadioDetail,
                onChooseRadio = shell::openRadioPicker,
                // A link in a message: by the same route as another app's.
                onOpenLink = { requests.offer(OpenRequest.Link(it, LinkOrigin.InApp)) },
            )
        }
        entry<UmshKey.MessageRequests>(metadata = detailPane(Destination.Conversations)) {
            RequestsScreen(
                onBack = if (twoPane) null else ({ shell.pop() }),
                onOpenRequest = { shell.push(Destination.Conversations, UmshKey.RequestThread(it)) },
                onOpenConversation = shell::openConversation,
            )
        }
        // Above Requests, in the same pane.
        entry<UmshKey.RequestThread>(metadata = detailPane(Destination.Conversations)) { key ->
            RequestThreadScreen(
                key.address,
                onBack = { shell.pop() },
                onGone = { shell.closeRequestThread(key) },
                onOpenConversation = shell::openConversation,
            )
        }
        // Above its thread, in the same pane.
        entry<UmshKey.ConversationInfo>(metadata = detailPane(Destination.Conversations)) { key ->
            ConversationInfoScreen(key.address, onBack = { shell.pop() }, onOpenGroup = shell::openGroupPageFromInfo)
        }
        entry<UmshKey.MessageDetails>(metadata = detailPane(Destination.Conversations)) { key ->
            MessageDetailsScreen(key, onBack = { shell.pop() }, onOpenPeer = { shell.openPeer(it, Destination.Conversations) })
        }
        entry<UmshKey.PeersRoot>(
            metadata = listPane(Destination.Peers) { NoPeerSelected() },
        ) {
            PeersScreen(
                reselects = shell.reselectCount(Destination.Peers),
                // Beside the list, the open peer's row is highlighted.
                // The list's detail page is the one above its root, whatever was opened from it.
                selected = if (twoPane) (shell.stacks.getValue(Destination.Peers).getOrNull(1) as? UmshKey.PeerPage)?.address else null,
                onOpen = shell::openPeerFromList,
                onDiscover = shell::openDiscoverFromList,
                onAddPeer = { shell.openAddPeer(Destination.Peers) },
                onScan = { shell.openScanner(ScanTarget.Root, Destination.Peers) },
                scanned = shell.scanned(ScanTarget.Root, Destination.Peers),
                onScannedExit = { exit ->
                    when (exit) {
                        is AddPeerExit.Page -> shell.openPeerFromList(exit.address)
                        is AddPeerExit.Conversation -> shell.openConversation(exit.address)
                        AddPeerExit.OwnIdentity -> shell.openOwnIdentity(twoPane)
                    }
                },
            )
        }
        // From the Peers list, the list's detail page; from New message, above the conversation list (D11).
        entry<UmshKey.AddPeer>(
            metadata = { key: UmshKey.AddPeer -> detailPane(key.destination) },
        ) { key ->
            val overDetail = shell.stacks.getValue(key.destination).indexOf(key) > 1
            val shown by viewModel.radio.collectAsStateWithLifecycle()
            AddPeerScreen(
                onBack = if (twoPane && !overDetail) null else ({ shell.pop() }),
                onExit = { exit -> leaveAddPeer(shell, key, exit, twoPane) },
                onEnterAddress = { prefill -> shell.openEnterAddress(key, prefill) },
                // A radio held: its page. None set up: Choose a radio (D20). Not yet known: nothing.
                onConnectRadio = when {
                    shown.radio != null -> shell::openRadioDetail
                    shown.known -> shell::openRadioPicker
                    else -> null
                },
                onCovered = { covered -> viewModel.meetPageCovered(key, covered) },
                onScan = { shell.openScanner(ScanTarget.AddPeer, key.destination) },
                scanned = shell.scanned(ScanTarget.AddPeer, key.destination),
            )
        }
        // Over the Add peer it came from, in the same pane; its exits are Add peer's, and close both.
        entry<UmshKey.EnterAddress>(
            metadata = { key: UmshKey.EnterAddress -> detailPane(key.destination) },
        ) { key ->
            val addPeer = UmshKey.AddPeer(key.destination)
            EnterAddressScreen(
                prefill = key.prefill?.let(GroupKeyText::open),
                onBack = { shell.pop() },
                onExit = { exit -> leaveAddPeer(shell, addPeer, exit, twoPane) },
                onScan = { shell.openScanner(ScanTarget.AddPeerField, key.destination) },
                scanned = shell.scanned(ScanTarget.AddPeerField, key.destination),
            )
        }
        // Over the Add peer it came from, in the same pane; Back leaves the attempt for both.
        entry<UmshKey.Exchange>(
            metadata = { key: UmshKey.Exchange -> detailPane(key.destination) },
        ) {
            ExchangeScreen(onBack = { shell.pop() })
        }
        // In the detail pane of the destination whose stack it is on; on Map, which has no list-detail, full width.
        entry<UmshKey.PeerPage>(
            metadata = { key: UmshKey.PeerPage -> detailPane(key.destination ?: Destination.Peers) },
        ) { key ->
            val destination = key.destination ?: Destination.Peers
            // Beside a list there is no Back, unless the page is pushed over another detail page.
            val stack = shell.stacks.getValue(destination)
            val overDetail = stack.indexOf(key) > 1
            PeerPageScreen(
                key.address,
                onBack = if (twoPane && !overDetail && destination.hasListDetail) null else ({ shell.pop() }),
                onConversation = { shell.openConversationFrom(key, it) },
                onOpenRoute = { shell.openRoute(key) },
                onOpenNeighbors = { shell.openNeighbors(key) },
                onOpenPfs = { shell.openPfs(key) },
                onOpenPeer = { shell.openPeer(it, destination) },
                onOpenManage = { shell.openManageDevice(it, destination) },
                onShowOnMap = shell::showOnMap,
            )
        }
        // Above the page that opened it, in the same pane (D12), and its categories above it.
        entry<UmshKey.ManageDevice>(
            metadata = { key: UmshKey.ManageDevice -> detailPane(key.destination ?: Destination.Peers) },
        ) { key ->
            ManageDeviceScreen(
                key.target,
                onBack = { shell.pop() },
                onOpenCategory = { shell.openManageCategory(key, it) },
                onOpenNeighbors = { shell.openNeighbors(key) },
                onOpenPeer = { shell.openPeer(it, key.destination) },
                onEnterDfu = { shell.openManageDfu(key.target) },
            )
        }
        entry<UmshKey.ManageCategory>(
            metadata = { key: UmshKey.ManageCategory -> detailPane(key.destination ?: Destination.Peers) },
        ) { key ->
            ManageCategoryScreen(key.target, key.category, onBack = { shell.pop() }, links = shell.categoryLinks(key))
        }
        entry<UmshKey.ManageMeshCore>(
            metadata = { key: UmshKey.ManageMeshCore -> detailPane(key.destination ?: Destination.Peers) },
        ) { key ->
            ManageCategoryScreen(key.target, UlcpManageCategory.REPEATER, onBack = { shell.pop() }, meshCore = true)
        }
        entry<UmshKey.ManageTimeZones>(
            metadata = { key: UmshKey.ManageTimeZones -> detailPane(key.destination ?: Destination.Peers) },
        ) { key ->
            TimeZoneListScreen(key.rule, onBack = { shell.pop() }, onChosen = { shell.deliverZone(key, it) })
        }
        // Above the page that opened it, in the same pane (D12).
        entry<UmshKey.Route>(
            metadata = { key: UmshKey.Route -> detailPane(key.destination ?: Destination.Peers) },
        ) { key ->
            val destination = key.destination ?: Destination.Peers
            RouteScreen(
                key.address,
                onBack = { shell.pop() },
                onOpenPeer = { shell.openPeer(it.address, destination) },
                onAskNear = { shell.openDiscover(key) },
                onEdit = { shell.openManualPath(key.address) },
            )
        }
        entry<UmshKey.PfsSession>(
            metadata = { key: UmshKey.PfsSession -> detailPane(key.destination ?: Destination.Peers) },
        ) { key ->
            PfsSessionScreen(key.address, onBack = { shell.pop() })
        }
        entry<UmshKey.Neighbors>(
            metadata = { key: UmshKey.Neighbors -> detailPane(key.destination ?: Destination.Peers) },
        ) { key ->
            val destination = key.destination ?: Destination.Peers
            NeighborsScreen(
                key.address,
                onBack = { shell.pop() },
                onOpenPeer = { shell.openPeer(it, destination) },
                onShowOnMap = shell::showOnMap,
            )
        }
        // From the Peers list, the list's detail page; from Ask near this node, above the Route page that asked.
        entry<UmshKey.Discover>(
            metadata = { key: UmshKey.Discover -> detailPane(key.destination ?: Destination.Peers) },
        ) { key ->
            val destination = key.destination ?: Destination.Peers
            val overDetail = shell.stacks.getValue(destination).indexOf(key) > 1
            DiscoverScreen(
                key.vantagePeer,
                onBack = if (twoPane && !overDetail && destination.hasListDetail) null else ({ shell.pop() }),
                onOpenPeer = { shell.openPeer(it, destination) },
            )
        }
        entry<UmshKey.MapRoot> {
            // The map loads its style only once its entry has arrived (ADR 0008).
            val transition = LocalNavAnimatedContentScope.current.transition
            MapScreen(
                settled = !transition.isRunning && transition.currentState == EnterExitState.Visible,
                focus = shell.mapFocus,
                onFocusTaken = shell::takeMapFocus,
                // Map has no list-detail: a node's page and Discover push full width on its own stack.
                onOpenPeer = { shell.push(Destination.Map, UmshKey.PeerPage(it, Destination.Map)) },
                onDiscover = { shell.push(Destination.Map, UmshKey.Discover(null, Destination.Map)) },
                onShowList = { shell.select(Destination.Peers) },
            )
        }
        entry<UmshKey.SettingsRoot>(
            // Settings opens Your identity beside the list rather than an empty pane.
            metadata = listPane(Destination.Settings) { YourIdentityScreen(onBack = null) },
        ) {
            val open = shell.stacks.getValue(Destination.Settings).lastOrNull()
            SettingsScreen(
                selected = when {
                    !twoPane -> null
                    open == UmshKey.RadioDetail -> SettingsRow.CompanionRadio
                    open == UmshKey.Notifications -> SettingsRow.Notifications
                    open == UmshKey.Routing -> SettingsRow.Routing
                    open == UmshKey.Storage -> SettingsRow.Storage
                    open == UmshKey.Diagnostics -> SettingsRow.Diagnostics
                    open == UmshKey.About || open == UmshKey.Licenses -> SettingsRow.About
                    open == UmshKey.Groups || open is UmshKey.GroupPage -> SettingsRow.Groups
                    // Reached from Companion radio's Radio identity row.
                    open is PeerPageKey -> SettingsRow.CompanionRadio
                    else -> SettingsRow.YourIdentity
                },
                onOpenIdentity = {
                    // Beside the list Your identity is the placeholder: the
                    // root shows it, and pushing it would only give Back a
                    // step that changes nothing.
                    if (twoPane) shell.showRoot(Destination.Settings) else shell.openDetail(UmshKey.YourIdentity)
                },
                onOpenRadio = { shell.openDetail(Destination.Settings, UmshKey.RadioDetail) },
                onChooseRadio = shell::openRadioPicker,
                onOpenNotifications = { shell.openDetail(Destination.Settings, UmshKey.Notifications) },
                onOpenGroups = shell::openGroups,
                onOpenRouting = { shell.openDetail(Destination.Settings, UmshKey.Routing) },
                onOpenStorage = { shell.openDetail(Destination.Settings, UmshKey.Storage) },
                onOpenDiagnostics = { shell.openDetail(Destination.Settings, UmshKey.Diagnostics) },
                onOpenAbout = { shell.openDetail(Destination.Settings, UmshKey.About) },
                onSetUpDevice = shell::openDeviceSetup,
                reselects = shell.reselectCount(Destination.Settings),
            )
        }
        entry<UmshKey.YourIdentity>(metadata = detailPane(Destination.Settings)) {
            YourIdentityScreen(onBack = if (twoPane) null else ({ shell.pop() }))
        }
        entry<UmshKey.Notifications>(metadata = detailPane(Destination.Settings)) {
            NotificationsSettingsScreen(onBack = if (twoPane) null else ({ shell.pop() }))
        }
        entry<UmshKey.Routing>(metadata = detailPane(Destination.Settings)) {
            RoutingScreen(onBack = if (twoPane) null else ({ shell.pop() }))
        }
        entry<UmshKey.Storage>(metadata = detailPane(Destination.Settings)) {
            StorageScreen(onBack = if (twoPane) null else ({ shell.pop() }))
        }
        entry<UmshKey.Diagnostics>(metadata = detailPane(Destination.Settings)) {
            DiagnosticsScreen(onBack = if (twoPane) null else ({ shell.pop() }))
        }
        entry<UmshKey.About>(metadata = detailPane(Destination.Settings)) {
            AboutScreen(
                onBack = if (twoPane) null else ({ shell.pop() }),
                onOpenLicenses = { shell.push(Destination.Settings, UmshKey.Licenses) },
            )
        }
        // Above About, in the same pane, with Back to it.
        entry<UmshKey.Licenses>(metadata = detailPane(Destination.Settings)) {
            LicensesScreen(onBack = { shell.pop() })
        }
        entry<UmshKey.Groups>(metadata = detailPane(Destination.Settings)) {
            GroupsScreen(
                onBack = if (twoPane) null else ({ shell.pop() }),
                onOpen = shell::openGroupPage,
                onJoin = { shell.openGroupJoin() },
                onCreate = shell::openGroupCreate,
            )
        }
        // Above Groups, or above Conversation info, in the same pane, with Back to it.
        entry<UmshKey.GroupPage>(
            metadata = { key: UmshKey.GroupPage -> detailPane(key.destination) },
        ) { key ->
            GroupPageScreen(key.id, onBack = { shell.pop() }, onConversation = { shell.openConversationFrom(key, it) })
        }
        entry<UmshKey.RadioDetail>(metadata = detailPane(Destination.Settings)) {
            // As above the shell: the radio control and the banner would only
            // open this page again, over itself.
            CompositionLocalProvider(LocalTopBarRadioControl provides null, LocalScreenBanner provides null) {
                RadioDetailScreen(
                    onBack = if (twoPane) null else ({ shell.pop() }),
                    onGone = shell::closeRadioDetail,
                    onChooseRadio = shell::openRadioPicker,
                    onOpenPeer = { shell.openPeer(it, Destination.Settings) },
                    onOpenManage = { shell.openManageDevice(it, Destination.Settings) },
                )
            }
        }
    }
    val paneFocusDecorator = remember { paneFocusDecorator<NavKey>() }
    val paneRoleDecorator = remember { paneRoleDecorator<NavKey>() }
    val paneTitleDecorator = remember { paneTitleDecorator<NavKey>() }
    val decorated = Destination.entries.associateWith { destination ->
        key(destination) {
            rememberDecoratedNavEntries(
                shell.stacks.getValue(destination),
                listOf(
                    rememberSaveableStateHolderNavEntryDecorator<NavKey>(),
                    rememberViewModelStoreNavEntryDecorator<NavKey>(owner),
                    paneFocusDecorator,
                    paneRoleDecorator,
                    paneTitleDecorator,
                ),
                provider,
            )
        }
    }
    val conversations = decorated.getValue(Destination.Conversations)
    val shown = when (val selected = shell.selected) {
        Destination.Conversations -> conversations
        else -> conversations + decorated.getValue(selected)
    }
    NavDisplay(
        entries = shown,
        sceneStrategies = listOf(strategy),
        modifier = Modifier.testTag(Tags.NAV_DISPLAY),
        onBack = { shell.back() },
    )
}

/** What a management category page reaches above it, and what comes back to it (§2.3). */
private fun ShellState.categoryLinks(key: UmshKey.ManageCategory): CategoryLinks {
    val origin = key.resultOrigin
    return CategoryLinks(
        result = result(origin),
        takeResult = { takeResult(origin) },
        choosePlace = { latitude, longitude, precision -> openPlacePicker(origin, latitude, longitude, precision) },
        openTimeZones = { rule -> openTimeZones(key, rule) },
        openWifiNetwork = { ssid, kind, offered -> openWifiNetwork(key.target, ssid, kind, offered) },
        openPeer = { address -> openPeer(address, key.destination) },
        openMeshCore = { openMeshCore(key) },
        openRegionSuggestion = { request -> openRegionSuggestion(key, request) },
        openNodePicker = { use, request -> openNodePicker(origin, use, request) },
    )
}

/** Regions for this place, with Choose on map's place coming back to it. */
@Composable
private fun RegionSuggestion(shell: ShellState, key: UmshKey.RegionSuggestion) {
    val origin = key.pickerOrigin
    val waiting = shell.result(origin) as? PendingResult.Place
    RegionSuggestionScreen(
        request = key.request,
        onClose = { shell.popAppPage() },
        onAccepted = { shell.deliverRegions(key, RegionsOutcome.of(it, key.request)) },
        onChooseOnMap = { latitude, longitude -> shell.openPlacePicker(origin, latitude, longitude, null) },
        place = waiting?.let { it.latitude to it.longitude },
        takePlace = { shell.takeResult(origin) },
    )
}

/**
 * A page's pane on [destination]'s stack: its detail pane beside the
 * list, or, on Map, which has no list-detail, no pane at all, so it is
 * drawn alone, full width (§3.12). A detail pane is marked so the page
 * knows it sits beside its list ([paneRoleDecorator]).
 */
@OptIn(ExperimentalMaterial3AdaptiveApi::class)
private fun detailPane(destination: Destination): Map<String, Any> =
    if (destination.hasListDetail) ListDetailSceneStrategy.detailPane(destination) + (DETAIL_PANE_KEY to true) else emptyMap()

/**
 * A list's pane on [destination]'s stack, with the [placeholder] its detail
 * pane shows while nothing is open. The library draws the placeholder
 * itself, never as an entry, so [paneRoleDecorator] never reaches it; it is
 * only ever drawn beside its list, so it is marked so here.
 */
@OptIn(ExperimentalMaterial3AdaptiveApi::class)
private fun listPane(destination: Destination, placeholder: @Composable () -> Unit): Map<String, Any> =
    ListDetailSceneStrategy.listPane(destination) {
        CompositionLocalProvider(LocalPaneRole provides PaneRole.Beside, placeholder)
    }

/** Metadata naming an entry drawn in its destination's detail pane. */
private const val DETAIL_PANE_KEY = "umsh.detailPane"

/**
 * Tells each page whether it is drawn beside its list (G2): a detail
 * entry in a two-pane window is; every other entry is alone, so a page
 * on Map's stack draws no card. Per entry, not per scene, so the list
 * beside it is never wrapped too.
 */
private fun <T : Any> paneRoleDecorator(): NavEntryDecorator<T> =
    NavEntryDecorator { entry ->
        val beside = entry.metadata[DETAIL_PANE_KEY] == true && isTwoPaneLayout()
        CompositionLocalProvider(LocalPaneRole provides if (beside) PaneRole.Beside else PaneRole.Alone) { entry.Content() }
    }

/** Add peer's way out, from Add peer or from Enter address above it: either closes with it. */
private fun leaveAddPeer(shell: ShellState, addPeer: UmshKey.AddPeer, exit: AddPeerExit, twoPane: Boolean) {
    when (exit) {
        is AddPeerExit.Page -> shell.leaveAddPeerForPage(addPeer, exit.address)
        is AddPeerExit.Conversation -> shell.leaveAddPeerForConversation(addPeer, exit.address)
        AddPeerExit.OwnIdentity -> shell.leaveAddPeerForIdentity(addPeer, twoPane)
    }
}

/** The code waiting for a scan begun at [target] on [destination]'s stack, for its page to take. */
private fun ShellState.scanned(target: ScanTarget, destination: Destination): ScannedCode? =
    pendingScan?.takeIf { it.target == target && it.destination == destination }?.let { waiting ->
        ScannedCode(waiting.text) { takeScan(target, destination) }
    }

/**
 * Names each page's pane by its title, so TalkBack says where a person
 * arrived (P5b); a detail card beside a list stays unnamed ([ReportPaneTitle]).
 */
private fun <T : Any> paneTitleDecorator(): NavEntryDecorator<T> =
    NavEntryDecorator { entry -> TitledPane { entry.Content() } }

/**
 * Makes each page a focus target of its own. The list-detail scaffold moves
 * focus into its current pane whenever the panes change; without a target at
 * the page's root, that focus goes on to the page's first focusable child,
 * which in touch mode is its first text field. In two-pane Settings that was
 * Developer › Bridged radio: the list scrolled to it and the keyboard came up.
 * With this, the pane itself takes the focus and keyboard navigation starts
 * there.
 */
private fun <T : Any> paneFocusDecorator(): NavEntryDecorator<T> =
    NavEntryDecorator { entry ->
        Box(Modifier.focusTarget(), propagateMinConstraints = true) { entry.Content() }
    }
