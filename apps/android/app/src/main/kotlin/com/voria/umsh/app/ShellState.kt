package com.voria.umsh.app

import androidx.annotation.DrawableRes
import androidx.annotation.StringRes
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.MutableState
import androidx.compose.runtime.Stable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.Saver
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.navigation3.runtime.NavBackStack
import androidx.navigation3.runtime.NavKey
import androidx.navigation3.runtime.rememberNavBackStack
import com.voria.umsh.R
import com.voria.umsh.core.UlcpManageCategory
import com.voria.umsh.features.groups.GroupKeyText
import com.voria.umsh.features.peers.nodepicker.NodePickerRequest
import com.voria.umsh.features.regions.RegionRequest
import com.voria.umsh.features.regions.RegionsOutcome
import com.voria.umsh.features.remotemanagement.ManageTarget
import com.voria.umsh.features.remotemanagement.ValueFormats
import com.voria.umsh.features.remotemanagement.WifiDialogKind
import kotlinx.serialization.json.Json

/** The four destinations, in the bar's order (`navigation.svg`). */
enum class Destination(
    val root: UmshKey,
    @StringRes val label: Int,
    /** Outlined, when not selected. */
    @DrawableRes val icon: Int,
    /** Filled, when selected. */
    @DrawableRes val selectedIcon: Int,
    val tag: String,
) {
    Conversations(UmshKey.ConversationsRoot, R.string.nav_conversations, R.drawable.ic_forum_outlined, R.drawable.ic_forum, Tags.NAV_CONVERSATIONS),
    Peers(UmshKey.PeersRoot, R.string.nav_peers, R.drawable.ic_hub_outlined, R.drawable.ic_hub, Tags.NAV_PEERS),
    Map(UmshKey.MapRoot, R.string.nav_map, R.drawable.ic_map_outlined, R.drawable.ic_map, Tags.NAV_MAP),
    Settings(UmshKey.SettingsRoot, R.string.nav_settings, R.drawable.ic_settings_outlined, R.drawable.ic_settings, Tags.NAV_SETTINGS),
    ;

    /** Its pages sit beside its root on a wide window; Map's push full width over the map instead. */
    val hasListDetail: Boolean get() = this != Map
}

/**
 * Which destination is shown, and one back stack per destination. The
 * stacks survive destination switches, configuration changes and process
 * death; a mode switch makes a new shell and so new stacks.
 */
@Stable
class ShellState(
    selected: MutableState<Destination>,
    val stacks: Map<Destination, NavBackStack<NavKey>>,
    /**
     * The app-level stack: the shell at its root, and above it the pages
     * that belong to no destination (Radio Detail from the radio control).
     * Opening one never changes the selected destination.
     */
    val appStack: NavBackStack<NavKey>,
    pendingResult: MutableState<PendingResult?> = mutableStateOf(null),
    leftSinceLink: MutableState<Boolean> = mutableStateOf(false),
    mapFocus: MutableState<String?> = mutableStateOf(null),
) {
    var selected by selected
        private set

    /**
     * What a page above another handed back (a scanned code, a chosen place
     * or zone), until the page it is for takes it ([takeScan],
     * [takeResult]). Saved with the stacks, so a result handed back just
     * before process death still reaches its page; a group invitation's
     * key stays in this process ([GroupKeyText]), so that one does not.
     */
    var pendingResult by pendingResult
        private set

    /** A code the scanner recognized, waiting for the page the scan began on. */
    val pendingScan: PendingResult.Scan? get() = pendingResult as? PendingResult.Scan

    /**
     * The app was left ([appLeft]) since another app's link last opened a
     * page: whoever brings it back, that link's flow is over. Saved with
     * the stacks.
     */
    private var leftSinceLink by leftSinceLink

    /**
     * The pin Show on map asked for ([showOnMap]), until the Map tab has
     * shown it ([takeMapFocus]). Saved with the stacks, so a tap just
     * before process death still lands on its node.
     */
    var mapFocus by mapFocus
        private set

    private val reselects = mutableStateMapOf<Destination, Int>()

    val currentStack: NavBackStack<NavKey> get() = stacks.getValue(selected)

    /** The page on top of the shown destination. */
    val top: UmshKey? get() = currentStack.lastOrNull() as? UmshKey

    /** The page on screen: an app-level page over the shell, else [top]. */
    val shownTop: NavKey? get() = if (appStack.size > 1) appStack.last() else top

    /**
     * Bumped each time [destination] is reselected while its root is already
     * shown; the root scrolls to the top once per bump ([ScrollToTopOnReselect]).
     */
    fun reselectCount(destination: Destination): Int = reselects[destination] ?: 0

    /**
     * Tapping a destination: switches to it; when it is shown, pops it to its
     * root, or, already at the root, scrolls the root up.
     */
    fun select(destination: Destination) {
        if (destination != selected) {
            selected = destination
            return
        }
        if (stacks.getValue(destination).size > 1) {
            popToRoot(destination)
        } else {
            reselects[destination] = reselectCount(destination) + 1
        }
    }

    /**
     * Whether [key] is a page shown on [destination] right now: the top of
     * the selected destination, or its root beside it when [twoPane]. A page
     * drawn only behind a back preview, or beneath a page above the shell
     * (drawn beside the rail, D23), is not, so it neither marks read nor
     * takes focus (and the keyboard with it).
     */
    fun isShown(destination: Destination, key: UmshKey, twoPane: Boolean): Boolean {
        if (destination != selected || appStack.size > 1) return false
        val stack = stacks.getValue(destination)
        return stack.lastOrNull() == key || (twoPane && stack.firstOrNull() == key)
    }

    /**
     * Radio Detail above the shell, as the radio control opens it; once,
     * however often it is asked, and not over Settings' Companion radio,
     * which is already the page.
     */
    fun openRadioDetail() {
        if (appStack.lastOrNull() == UmshKey.RadioDetail) return
        if (selected == Destination.Settings && stacks.getValue(Destination.Settings).lastOrNull() == UmshKey.RadioDetail) return
        appStack.add(UmshKey.RadioDetail)
    }

    /**
     * Choose a radio above the shell (and above Radio Detail, when that
     * opened it); once, however often it is asked.
     */
    fun openRadioPicker() {
        if (appStack.lastOrNull() == UmshKey.RadioPicker) return
        appStack.add(UmshKey.RadioPicker)
    }

    /** The QR scanner above the shell, for a scan begun at [target] on [destination]'s stack; once. */
    fun openScanner(target: ScanTarget, destination: Destination) = pushOnce(appStack, UmshKey.Scanner(target, destination))

    /**
     * [scanner] recognized [text]: it closes, and the code waits for the page
     * the scan began on, which previews it.
     */
    fun deliverScan(scanner: UmshKey.Scanner, text: String) {
        pendingResult = PendingResult.Scan(scanner.target, scanner.destination, text)
        appStack.removeAll { it == scanner }
    }

    /** The code waiting for a scan begun at [target] on [destination]'s stack, taken once; null with none. */
    fun takeScan(target: ScanTarget, destination: Destination): String? =
        (takeResult(PendingResult.Scan.origin(target, destination)) as? PendingResult.Scan)?.text

    /** What waits for the page [origin] names; null with none. Reading it takes nothing. */
    fun result(origin: String): PendingResult? = pendingResult?.takeIf { it.origin == origin }

    /** What waits for the page [origin] names, taken once; null with none. */
    fun takeResult(origin: String): PendingResult? {
        val waiting = result(origin) ?: return null
        pendingResult = null
        return waiting
    }

    /** Choose a place above the shell, for the page [origin] names; once. */
    fun openPlacePicker(origin: String, latitude: Double?, longitude: Double?, precision: Int?) =
        pushOnce(appStack, UmshKey.PlacePicker(origin, latitude, longitude, precision))

    /** [picker] chose a place: it closes, and the place waits for the page that opened it. */
    fun deliverPlace(picker: UmshKey.PlacePicker, latitude: Double, longitude: Double, precision: Int?) {
        pendingResult = PendingResult.Place(picker.origin, latitude, longitude, precision)
        appStack.removeAll { it == picker }
    }

    /** The time zone list above [page] (a Time page), on the same stack, with [rule] checked. */
    fun openTimeZones(page: UmshKey.ManageCategory, rule: String) =
        pushOnce(page.destination?.let(stacks::getValue) ?: appStack, UmshKey.ManageTimeZones(page.target, page.destination, rule))

    /** [list] chose [rule]: it closes, and the zone waits for the Time page beneath it. */
    fun deliverZone(list: UmshKey.ManageTimeZones, rule: String) {
        pendingResult = PendingResult.Zone(UmshKey.ManageCategory(list.target, UlcpManageCategory.TIME, list.destination).resultOrigin, rule)
        val stack = list.destination?.let(stacks::getValue) ?: appStack
        closeFrom(stack, list)
    }

    /**
     * Every page on a stack that a place, zone, region list or nodes can go back
     * to: a management page by its [resultOrigin], Regions for this place
     * by its picker's origin.
     */
    private val resultOrigins: Set<String>
        get() = (stacks.values + listOf(appStack)).flatMapTo(HashSet()) { stack ->
            stack.mapNotNull {
                when (it) {
                    is UmshKey.ManageCategory -> it.resultOrigin
                    is UmshKey.RegionSuggestion -> it.pickerOrigin
                    UmshKey.DeviceSetup -> SETUP_FORM_ORIGIN
                    else -> null
                }
            }
        }

    /** A dialog that hands something back, open for a page on no stack. */
    private fun orphaned(key: NavKey, live: Set<String>): Boolean = when (key) {
        is UmshKey.PlacePicker -> key.origin !in live
        is UmshKey.RegionSuggestion -> key.origin !in live
        is UmshKey.NodePicker -> key.origin !in live
        else -> false
    }

    /** A picker or suggestion open, or a result waiting, for a page on no stack ([closeOrphanedResults]). */
    val holdsOrphanedResults: Boolean
        get() {
            val live = resultOrigins
            val waiting = pendingResult
            return appStack.any { orphaned(it, live) } ||
                (waiting != null && waiting !is PendingResult.Scan && waiting.origin !in live)
        }

    /**
     * A picker belongs to the page that opened it, and a place or zone to
     * the page it goes back to: once that page is on no stack (Back, its
     * radio let go, its peer removed), the picker closes, with whatever is
     * above it, and what waited is dropped, so a page opened later under
     * the same name never takes it as an edit.
     */
    fun closeOrphanedResults() {
        val live = resultOrigins
        val index = appStack.indexOfFirst { orphaned(it, live) }
        if (index >= 1) while (appStack.size > index) appStack.removeAt(appStack.lastIndex)
        // Read again: a suggestion just closed takes its own picker's origin with it.
        val waiting = pendingResult
        if (waiting != null && waiting !is PendingResult.Scan && waiting.origin !in resultOrigins) pendingResult = null
    }

    /** MeshCore above [page] (a Repeater page), on the same stack. */
    fun openMeshCore(page: UmshKey.ManageCategory) =
        pushOnce(page.destination?.let(stacks::getValue) ?: appStack, UmshKey.ManageMeshCore(page.target, page.destination))

    /** Regions for this place above the shell, for [page] (a Repeater page); once. */
    fun openRegionSuggestion(page: UmshKey.ManageCategory, request: RegionRequest) =
        pushOnce(appStack, UmshKey.RegionSuggestion(page.resultOrigin, request))

    /** [suggestion] was accepted: it closes, and the list waits for the editor that opened it. */
    fun deliverRegions(suggestion: UmshKey.RegionSuggestion, outcome: RegionsOutcome) {
        pendingResult = PendingResult.Regions(suggestion.origin, outcome)
        closeFrom(appStack, suggestion)
    }

    /** Choose nodes above the shell, for the list [origin]'s page shows; once. */
    fun openNodePicker(origin: String, use: NodePickerUse, request: NodePickerRequest) = pushOnce(
        appStack,
        UmshKey.NodePicker(origin, use, request.chosen.toList(), request.excluded.toList(), request.limit),
    )

    /** [picker]'s nodes were chosen: it closes, and they wait for the page that opened it. */
    fun deliverNodes(picker: UmshKey.NodePicker, addresses: List<String>) {
        pendingResult = PendingResult.Nodes(picker.origin, picker.use, addresses)
        closeFrom(appStack, picker)
    }

    /** Choose a radio is done: closed, back to whatever opened it. */
    fun closeRadioPicker() {
        appStack.removeAll { it == UmshKey.RadioPicker }
    }

    /**
     * A notification's or shortcut's tap (product-structure, "Notification
     * taps"): Conversations selected, with that conversation open above its
     * list, and no app-level page over it.
     */
    fun openConversation(address: String) {
        while (appStack.size > 1) appStack.removeAt(appStack.lastIndex)
        selected = Destination.Conversations
        openDetail(Destination.Conversations, UmshKey.Thread(address))
    }

    /** Message requests: Conversations selected, Requests open above its list, no app-level page over it. */
    fun openMessageRequests() {
        while (appStack.size > 1) appStack.removeAt(appStack.lastIndex)
        selected = Destination.Conversations
        openDetail(Destination.Conversations, UmshKey.MessageRequests)
    }

    /**
     * A peer's page pushed on [destination]'s stack, above whatever it shows
     * (a thread, Message details, Radio Detail in Settings); above the shell
     * when [destination] is null (from Radio Detail there). Once: when the
     * page is already on that stack, the stack goes back to it.
     */
    fun openPeer(address: String, destination: Destination?) {
        val key = UmshKey.PeerPage(address, destination)
        pushOnce(destination?.let(stacks::getValue) ?: appStack, key)
    }

    /**
     * The node an opened link names: its page above whatever was showing
     * (product-structure, "Deep links" 2.3), with Close (`peer-page.svg` 5).
     * A page the same node already has from a link closes first, with
     * whatever is above it, so the page shown is this link's.
     */
    fun openLinkedPeer(address: String, origin: LinkOrigin) {
        val index = appStack.indexOfFirst { it is UmshKey.PeerPage && it.link != null && it.address == address }
        if (index >= 1) while (appStack.size > index) appStack.removeAt(appStack.lastIndex)
        appStack.add(UmshKey.PeerPage(address, null, origin))
        if (origin == LinkOrigin.OtherApp) leftSinceLink = false
    }

    /**
     * Whether closing the top app-level page leaves the app: a page another
     * app's link opened is the only thing that link added, so Close and
     * Back on it return to that app (D7), until the app is left some other
     * way. Brought back from the launcher or Recents, the page closes to
     * the shell.
     */
    val closingLeavesApp: Boolean
        get() = !leftSinceLink && appStack.size > 1 && (appStack.last() as? UmshKey.PeerPage)?.link == LinkOrigin.OtherApp

    /** The app is no longer seen (not a recreation): a link's page no longer leads back out of it. */
    fun appLeft() {
        leftSinceLink = true
    }

    /** Route from [page]: pushed on the stack the page is on (D12), above the shell with it. */
    fun openRoute(page: UmshKey.PeerPage) {
        val key = UmshKey.Route(page.address, page.destination)
        pushOnce(page.destination?.let(stacks::getValue) ?: appStack, key)
    }

    /** The manual path editor for [address]: above the shell, over whatever stack the Route page is on. */
    fun openManualPath(address: String) = pushOnce(appStack, UmshKey.ManualPath(address))

    /** The PFS session page from [page]: pushed on the stack the page is on (D12), above the shell with it. */
    fun openPfs(page: UmshKey.PeerPage) {
        val key = UmshKey.PfsSession(page.address, page.destination)
        pushOnce(page.destination?.let(stacks::getValue) ?: appStack, key)
    }

    /** Neighbors from [page]: pushed on the stack the page is on (D12), above the shell with it. */
    fun openNeighbors(page: UmshKey.PeerPage) {
        val key = UmshKey.Neighbors(page.address, page.destination)
        pushOnce(page.destination?.let(stacks::getValue) ?: appStack, key)
    }

    /**
     * Manage device for [target], from a page on [destination]'s stack
     * (null: above the shell): pushed on that stack (D12, §2.3).
     */
    fun openManageDevice(target: ManageTarget, destination: Destination?) =
        pushOnce(destination?.let(stacks::getValue) ?: appStack, UmshKey.ManageDevice(target, destination))

    /** A category of [page]'s device, above it on the same stack. */
    fun openManageCategory(page: UmshKey.ManageDevice, category: UlcpManageCategory) =
        pushOnce(page.destination?.let(stacks::getValue) ?: appStack, UmshKey.ManageCategory(page.target, category, page.destination))

    /** Neighbors from Manage device [page] on a node: above it, on the same stack. */
    fun openNeighbors(page: UmshKey.ManageDevice) {
        val address = (page.target as? ManageTarget.Peer)?.address ?: return
        pushOnce(page.destination?.let(stacks::getValue) ?: appStack, UmshKey.Neighbors(address, page.destination))
    }

    /** Enter DFU mode for [target]: a full-screen dialog above the shell. */
    fun openManageDfu(target: ManageTarget) = pushOnce(appStack, UmshKey.ManageDfu(target))

    /** Join, Add or Edit network for [target]: a full-screen dialog above the shell. */
    fun openWifiNetwork(target: ManageTarget, ssid: ByteArray, kind: WifiDialogKind, offered: Int? = null) =
        pushOnce(appStack, UmshKey.ManageWifiNetwork(target, ValueFormats.hex(ssid), kind, offered))

    /**
     * Close every management page on a companion radio other than the one
     * held now ([linkId]; null with none), with whatever is above it: the
     * core's companion engine is bound to the driver it opened with, so a
     * page on another radio's would manage nothing (§2.3).
     */
    fun closeRadioManagementNotFor(linkId: String?) {
        val stale = { key: NavKey ->
            val target = when (key) {
                is UmshKey.ManageDevice -> key.target
                is UmshKey.ManageCategory -> key.target
                is UmshKey.ManageDfu -> key.target
                is UmshKey.ManageWifiNetwork -> key.target
                is UmshKey.ManageTimeZones -> key.target
                is UmshKey.ManageMeshCore -> key.target
                else -> null
            }
            target is ManageTarget.Radio && target.linkId != linkId
        }
        (stacks.values + listOf(appStack)).forEach { stack ->
            val index = stack.indexOfFirst(stale)
            if (index >= 1) while (stack.size > index) stack.removeAt(stack.lastIndex)
        }
    }

    /** Set up a device above the shell (`device-setup.svg`); once. */
    fun openDeviceSetup() = pushOnce(appStack, UmshKey.DeviceSetup)

    /**
     * Manage device over the device the setup flow holds, above the flow
     * on the app stack (DP4-137); once. Its categories push after it.
     */
    fun openSetupManagement() = pushOnce(appStack, UmshKey.ManageDevice(ManageTarget.Setup, null))

    /** Whether a Manage device page over the setup flow's device is on the app stack. */
    val showsSetupManagement: Boolean
        get() = appStack.any { it is UmshKey.ManageDevice && it.target == ManageTarget.Setup }

    /** Regions for this place above the setup flow, for its form; once. */
    fun openSetupRegionSuggestion(request: RegionRequest) = pushOnce(appStack, UmshKey.RegionSuggestion(SETUP_FORM_ORIGIN, request))

    /**
     * The setup flow let its device go, or holds none (a key restored after
     * process death): every page naming [ManageTarget.Setup] closes, with
     * whatever is above it, and so do Regions for this place and a node
     * picker over the form. The flow itself stays.
     */
    fun closeSetupPages() {
        val stale = { key: NavKey ->
            when (key) {
                is UmshKey.ManageDevice -> key.target == ManageTarget.Setup
                is UmshKey.ManageCategory -> key.target == ManageTarget.Setup
                is UmshKey.ManageDfu -> key.target == ManageTarget.Setup
                is UmshKey.ManageWifiNetwork -> key.target == ManageTarget.Setup
                is UmshKey.ManageTimeZones -> key.target == ManageTarget.Setup
                is UmshKey.ManageMeshCore -> key.target == ManageTarget.Setup
                is UmshKey.RegionSuggestion -> key.origin == SETUP_FORM_ORIGIN
                is UmshKey.NodePicker -> key.origin == SETUP_FORM_ORIGIN
                else -> false
            }
        }
        val index = appStack.indexOfFirst(stale)
        if (index >= 1) while (appStack.size > index) appStack.removeAt(appStack.lastIndex)
    }

    /** Ask near this node on [route]: Discover aimed at its peer, on the stack the Route page is on (D12). */
    fun openDiscover(route: UmshKey.Route) {
        val key = UmshKey.Discover(route.address, route.destination)
        pushOnce(route.destination?.let(stacks::getValue) ?: appStack, key)
    }

    /** The Peers list's Discover peers: as the list's one detail page, asking nearby. */
    fun openDiscoverFromList() = openDetail(Destination.Peers, UmshKey.Discover(null, Destination.Peers))

    /** A Peers row: the node's page as the Peers list's one detail page. */
    fun openPeerFromList(address: String) = openDetail(Destination.Peers, UmshKey.PeerPage(address, Destination.Peers))

    /** Add peer on [destination]'s stack, as its list's one detail page (D11 for Conversations). */
    fun openAddPeer(destination: Destination) = openDetail(destination, UmshKey.AddPeer(destination))

    /**
     * Enter address over [addPeer], prefilled with [prefill] (a scanned
     * link, previewed at once) or empty. Add peer's exits close both
     * ([leaveAddPeerForPage] and the rest), since they close Add peer and
     * whatever is above it.
     */
    fun openEnterAddress(addPeer: UmshKey.AddPeer, prefill: String?) =
        push(addPeer.destination, UmshKey.EnterAddress(addPeer.destination, prefill?.let(GroupKeyText::seal)))

    /**
     * Add peer is done with a node: [address]'s page takes its place on the
     * same stack (`add-peer.svg` 3), so Back from the page returns to the
     * list, not to a preview already used.
     */
    fun leaveAddPeerForPage(addPeer: UmshKey.AddPeer, address: String) {
        val stack = stacks.getValue(addPeer.destination)
        closeFrom(stack, addPeer)
        pushOnce(stack, UmshKey.PeerPage(address, addPeer.destination))
    }

    /** Add peer is done with a conversation: Add peer closes, and the conversation opens on Conversations. */
    fun leaveAddPeerForConversation(addPeer: UmshKey.AddPeer, conversation: String) {
        closeFrom(stacks.getValue(addPeer.destination), addPeer)
        openConversation(conversation)
    }

    /**
     * This phone's own identity was entered in Add peer: Add peer closes and
     * Settings opens at Your identity, as a link to this phone does
     * (product-structure, "Deep links" 2). Beside the Settings list, Your
     * identity is its root's own detail, so the root is enough.
     */
    fun leaveAddPeerForIdentity(addPeer: UmshKey.AddPeer, twoPane: Boolean) {
        closeFrom(stacks.getValue(addPeer.destination), addPeer)
        openOwnIdentity(twoPane)
    }

    /**
     * Settings at Your identity, with no app-level page over the shell: where
     * this phone's own code leads, entered or scanned.
     */
    fun openOwnIdentity(twoPane: Boolean) {
        while (appStack.size > 1) appStack.removeAt(appStack.lastIndex)
        selected = Destination.Settings
        if (twoPane) showRoot(Destination.Settings) else openDetail(Destination.Settings, UmshKey.YourIdentity)
    }

    /**
     * The shown destination's pages follow Add peer's exchange
     * (`nearby-exchange.svg`): codes to compare push the code page over
     * Add peer; anything else (back to the radar, ended, closed, or never
     * there, as after process death) closes it, so an ending shows its
     * notice on the radar; contacts crossed replace Add peer and the code
     * page with the new peer's page (board 6), so Back leads to the list,
     * not to the code. The exchange is open only while Add peer or the code
     * page is the shown top page, so other stacks never need following
     * until they are shown, nor this one while an app-level page is over
     * the shell.
     */
    fun followMeet(step: MeetStep) {
        if (appStack.size > 1) return
        val stack = currentStack
        when (val top = stack.lastOrNull()) {
            is UmshKey.AddPeer -> when (step) {
                MeetStep.Comparing -> pushOnce(stack, UmshKey.Exchange(top.destination))
                is MeetStep.Exchanged -> leaveAddPeerForPage(top, step.peerAddress)
                MeetStep.None -> Unit
            }
            is UmshKey.Exchange -> when (step) {
                MeetStep.Comparing -> Unit
                is MeetStep.Exchanged -> leaveAddPeerForPage(UmshKey.AddPeer(top.destination), step.peerAddress)
                MeetStep.None -> stack.removeAt(stack.lastIndex)
            }
            else -> Unit
        }
    }

    /** Close [key] and whatever is above it in [stack]; nothing when it is not there or is the root. */
    private fun closeFrom(stack: NavBackStack<NavKey>, key: UmshKey) {
        val index = stack.indexOf(key)
        if (index < 1) return
        while (stack.size > index) stack.removeAt(stack.lastIndex)
    }

    /**
     * A notification about a node that sends no text (product-structure,
     * "Notification taps" 3): Peers selected, with its page open above the
     * list, and no app-level page over it.
     */
    fun showPeer(address: String) {
        while (appStack.size > 1) appStack.removeAt(appStack.lastIndex)
        selected = Destination.Peers
        openPeerFromList(address)
    }

    /**
     * Message on [page]: back to the thread beneath it when that is this
     * conversation (iOS `returnToConversation`), else [conversation] opened
     * on Conversations.
     */
    fun openConversationFrom(page: UmshKey.PeerPage, conversation: String) {
        val stack = page.destination?.let(stacks::getValue) ?: appStack
        val index = stack.lastIndexOf(page)
        if (page.destination == Destination.Conversations && index >= 1 && stack[index - 1] == UmshKey.Thread(conversation)) {
            while (stack.size > index) stack.removeAt(stack.lastIndex)
            selected = Destination.Conversations
            return
        }
        openConversation(conversation)
    }

    /**
     * Show on map (a peer page's map card, a neighbor's menu): the Map tab
     * selected at its root with [pin] (a [com.voria.umsh.models.MapNode]
     * key) selected and flown to, and no app-level page over it, which
     * would hide the map (iOS `showOnMap`). A peer page on the Map stack
     * shows on the map by going back to it.
     */
    fun showOnMap(pin: String) {
        while (appStack.size > 1) appStack.removeAt(appStack.lastIndex)
        mapFocus = pin
        selected = Destination.Map
        popToRoot(Destination.Map)
    }

    /** The Map tab has shown [pin]: done, unless another was asked for meanwhile. */
    fun takeMapFocus(pin: String) {
        if (mapFocus == pin) mapFocus = null
    }

    /** Close an app-level page: back to the shell as it was left. False with none open. */
    fun popAppPage(): Boolean {
        if (appStack.size <= 1) return false
        appStack.removeAt(appStack.lastIndex)
        return true
    }

    /**
     * Radio Detail is gone (its radio forgotten or erased): closed wherever
     * it is open, above the shell and in the Settings stack.
     */
    fun closeRadioDetail() {
        appStack.removeAll { it == UmshKey.RadioDetail }
        stacks.getValue(Destination.Settings).let { stack ->
            val index = stack.indexOf(UmshKey.RadioDetail)
            if (index >= 1) while (stack.size > index) stack.removeAt(stack.lastIndex)
        }
    }

    /** Back on a page or a root: pops the stack, or at the root of Peers, Map or Settings selects Conversations. */
    fun back(): Boolean = pop() || backAtRoot()

    /** Push [key] on the shown destination's stack. */
    fun push(key: UmshKey) {
        currentStack.add(key)
    }

    /** Push [key] on [destination]'s stack, once: when it is already there, back to it. */
    fun push(destination: Destination, key: UmshKey) = pushOnce(stacks.getValue(destination), key)

    /**
     * [key] on top of [stack], never twice in it: a key names its page's
     * saved state and ViewModels, so two copies would share them. A path
     * that loops back (a hop's page whose route runs through this node)
     * returns to the page already open.
     */
    private fun pushOnce(stack: NavBackStack<NavKey>, key: UmshKey) {
        val index = stack.indexOf(key)
        if (index < 0) {
            stack.add(key)
        } else {
            while (stack.size > index + 1) stack.removeAt(stack.lastIndex)
        }
    }

    /** Close [thread] and whatever is above it, wherever it is in its stack. */
    fun closeThread(thread: UmshKey.Thread) {
        val stack = stacks.getValue(Destination.Conversations)
        val index = stack.indexOf(thread)
        if (index < 1) return
        while (stack.size > index) stack.removeAt(stack.lastIndex)
    }

    /** Close [thread] and whatever is above it: the request is gone, accepted or deleted, here or anywhere. */
    fun closeRequestThread(thread: UmshKey.RequestThread) {
        val stack = stacks.getValue(Destination.Conversations)
        val index = stack.indexOf(thread)
        if (index < 1) return
        while (stack.size > index) stack.removeAt(stack.lastIndex)
    }

    /**
     * Open [key] as the destination's one detail page: what a list row
     * does. Beside a list it replaces the page shown, rather than stacking.
     */
    fun openDetail(key: UmshKey) = openDetail(selected, key)

    /** [openDetail] on [destination]'s stack. */
    fun openDetail(destination: Destination, key: UmshKey) {
        popToRoot(destination)
        stacks.getValue(destination).add(key)
    }

    /**
     * Close every thread whose conversation is not among [conversations],
     * with any page above it: what it showed is gone, removed here or
     * anywhere else.
     */
    fun closeThreadsNotIn(conversations: Set<String>) {
        val stack = stacks.getValue(Destination.Conversations)
        val index = stack.indexOfFirst { it is UmshKey.Thread && it.address !in conversations }
        if (index < 1) return
        while (stack.size > index) stack.removeAt(stack.lastIndex)
    }

    /**
     * Close every page about a peer not among [peers] ([PeerPageKey]), with
     * whatever is above it, on every destination's stack and above the
     * shell: the peer was removed here or anywhere else, or erased.
     */
    fun closePeerPagesNotIn(peers: Set<String>) {
        val gone = { key: NavKey -> key is PeerPageKey && key.peerAddress?.let { it !in peers } == true }
        (stacks.values + listOf(appStack)).forEach { stack ->
            val index = stack.indexOfFirst(gone)
            if (index >= 1) while (stack.size > index) stack.removeAt(stack.lastIndex)
        }
    }

    /**
     * Close every group page whose group is not among [joined] (this
     * phone's joined groups' record IDs), with whatever is above it: the group
     * was left here or anywhere else, or erased.
     */
    fun closeGroupPagesNotIn(joined: Set<String>) {
        val gone = { key: NavKey -> key is UmshKey.GroupPage && key.id !in joined }
        (stacks.values + listOf(appStack)).forEach { stack ->
            val index = stack.indexOfFirst(gone)
            if (index >= 1) while (stack.size > index) stack.removeAt(stack.lastIndex)
        }
    }

    /** Settings › Groups, as the Settings list's one detail page. */
    fun openGroups() = openDetail(Destination.Settings, UmshKey.Groups)

    /** A group's page, above Groups in Settings; once. */
    fun openGroupPage(id: String) {
        val stack = stacks.getValue(Destination.Settings)
        if (UmshKey.Groups !in stack) openGroups()
        pushOnce(stack, UmshKey.GroupPage(id))
    }

    /** A group conversation's Conversation info, above its thread on Conversations; once. */
    fun openConversationInfo(address: String) = push(Destination.Conversations, UmshKey.ConversationInfo(address))

    /** A group's page from Conversation info's header: on the Conversations stack, above it; once. */
    fun openGroupPageFromInfo(id: String) = push(Destination.Conversations, UmshKey.GroupPage(id, Destination.Conversations))

    /**
     * The group page's Conversation: back to the thread beneath it when
     * [page] is on Conversations above that conversation's thread, else
     * [conversation] opened on Conversations.
     */
    fun openConversationFrom(page: UmshKey.GroupPage, conversation: String) {
        val stack = stacks.getValue(page.destination)
        val thread = stack.indexOf(UmshKey.Thread(conversation))
        if (page.destination == Destination.Conversations && thread >= 1 && thread < stack.lastIndexOf(page)) {
            while (stack.size > thread + 1) stack.removeAt(stack.lastIndex)
            selected = Destination.Conversations
            return
        }
        openConversation(conversation)
    }

    /** Join group above the shell ([UmshKey.GroupJoin]); once. */
    fun openGroupJoin(input: String? = null, forChat: Boolean = false) =
        pushOnce(appStack, UmshKey.GroupJoin(input?.let(GroupKeyText::seal), forChat))

    /** New private group above the shell; once. */
    fun openGroupCreate() = pushOnce(appStack, UmshKey.GroupCreate)

    /**
     * An opened group link (product-structure, "Deep links" 1): Settings
     * selected at Groups, and Join group over it with the link filled
     * in, in place of any page above the shell. Each opening is a new
     * page, even of the link already shown: one the user edited is not kept.
     */
    fun openGroupLink(uri: String) {
        val opening = appStack.maxOf { (it as? UmshKey.GroupJoin)?.opening ?: 0L } + 1
        while (appStack.size > 1) appStack.removeAt(appStack.lastIndex)
        selected = Destination.Settings
        openGroups()
        appStack.add(UmshKey.GroupJoin(GroupKeyText.seal(uri), opening = opening))
    }

    /** New private group made [id]: the dialog closes on its page, where Share holds the invitation (board 4). */
    fun leaveGroupCreate(id: String) {
        appStack.removeAll { it == UmshKey.GroupCreate }
        selected = Destination.Settings
        openGroupPage(id)
    }

    /**
     * [join] is done: it closes, and when the join opened the group's
     * conversation ([conversation]: New group chat's), that opens on
     * Conversations; otherwise the page beneath (Groups) shows the group.
     */
    fun leaveGroupJoin(join: UmshKey.GroupJoin, conversation: String?) {
        appStack.removeAll { it == join }
        if (conversation != null) openConversation(conversation)
    }

    /** [destination] at its root: what its list shows, with its detail placeholder beside it. */
    fun showRoot(destination: Destination) = popToRoot(destination)

    /** Back on a pushed page. False at a root. */
    fun pop(): Boolean {
        val stack = currentStack
        if (stack.size <= 1) return false
        stack.removeAt(stack.lastIndex)
        return true
    }

    /** Back at the root of Peers, Map or Settings selects Conversations; false at Conversations. */
    fun backAtRoot(): Boolean {
        if (selected == Destination.Conversations) return false
        selected = Destination.Conversations
        return true
    }

    private fun popToRoot(destination: Destination) {
        val stack = stacks.getValue(destination)
        while (stack.size > 1) stack.removeAt(stack.lastIndex)
    }
}

@Composable
fun rememberShellState(): ShellState {
    val selected = rememberSaveable { mutableStateOf(Destination.Conversations) }
    val stacks = Destination.entries.associateWith { rememberNavBackStack(it.root) }
    val appStack = rememberNavBackStack(UmshKey.Shell)
    val pendingResult = rememberSaveable(stateSaver = PendingResultSaver) { mutableStateOf(null) }
    val leftSinceLink = rememberSaveable { mutableStateOf(false) }
    val mapFocus = rememberSaveable { mutableStateOf<String?>(null) }
    // The stacks are the same instances on every pass.
    return remember { ShellState(selected, stacks, appStack, pendingResult, leftSinceLink, mapFocus) }
}

/**
 * A waiting result as strings, for the saved state: its kind, then its
 * fields. A scan holding a group key is gone after process death.
 */
private val PendingResultSaver: Saver<PendingResult?, Any> = Saver(
    save = { result ->
        when (result) {
            null -> null
            is PendingResult.Scan -> arrayListOf(SCAN, result.target.name, result.destination.name, GroupKeyText.seal(result.text))
            is PendingResult.Place -> arrayListOf(
                PLACE,
                result.origin,
                result.latitude.toString(),
                result.longitude.toString(),
                result.precision?.toString().orEmpty(),
            )
            is PendingResult.Zone -> arrayListOf(ZONE, result.origin, result.rule)
            is PendingResult.Regions -> arrayListOf(REGIONS, result.origin, Json.encodeToString(RegionsOutcome.serializer(), result.outcome))
            is PendingResult.Nodes -> arrayListOf(NODES, result.origin, result.use.name).apply { addAll(result.addresses) }
        }
    },
    restore = { saved ->
        @Suppress("UNCHECKED_CAST")
        val parts = saved as List<String>
        when (parts.first()) {
            SCAN -> GroupKeyText.open(parts[3])?.let { text ->
                PendingResult.Scan(ScanTarget.valueOf(parts[1]), Destination.valueOf(parts[2]), text)
            }
            PLACE -> PendingResult.Place(parts[1], parts[2].toDouble(), parts[3].toDouble(), parts[4].toIntOrNull())
            ZONE -> PendingResult.Zone(parts[1], parts[2])
            REGIONS -> runCatching { Json.decodeFromString(RegionsOutcome.serializer(), parts[2]) }.getOrNull()?.let {
                PendingResult.Regions(parts[1], it)
            }
            NODES -> NodePickerUse.entries.firstOrNull { it.name == parts[2] }?.let { PendingResult.Nodes(parts[1], it, parts.drop(3)) }
            else -> null
        }
    },
)

private const val SCAN = "scan"
private const val PLACE = "place"
private const val ZONE = "zone"
private const val REGIONS = "regions"
private const val NODES = "nodes"

/**
 * Where a management page's results go back to: the page itself, by its
 * device, category and stack, so two such pages on different stacks never
 * take each other's.
 */
val UmshKey.ManageCategory.resultOrigin: String
    get() = "manage/${destination?.name ?: "app"}/${target.originKey}/${category.name}"

/** Where Regions for this place and a node picker hand back to the setup flow's form. */
const val SETUP_FORM_ORIGIN = "setup/form"

private val ManageTarget.originKey: String
    get() = when (this) {
        is ManageTarget.Peer -> "peer:$address"
        is ManageTarget.Radio -> "radio:$linkId"
        ManageTarget.Setup -> "setup"
    }

/**
 * A root's half of reselect: scroll [list] to the top once for each bump of
 * [reselects]. The last bump handled is saved with the root, so the root
 * coming back (Back from a pushed page, a destination switch, a rotation)
 * does not scroll it again.
 */
@Composable
fun ScrollToTopOnReselect(reselects: Int, list: LazyListState) {
    var handled by rememberSaveable { mutableIntStateOf(reselects) }
    LaunchedEffect(reselects) {
        if (reselects > handled) {
            handled = reselects
            list.animateScrollToItem(0)
        }
    }
}
