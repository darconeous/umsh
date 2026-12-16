package com.voria.umsh.app

import androidx.annotation.StringRes
import androidx.navigation3.runtime.NavKey
import com.voria.umsh.R
import com.voria.umsh.core.UlcpManageCategory
import com.voria.umsh.features.peers.PeerFilter
import com.voria.umsh.features.regions.RegionRequest
import com.voria.umsh.features.regions.RegionsOutcome
import com.voria.umsh.features.remotemanagement.ManageTarget
import com.voria.umsh.features.remotemanagement.WifiDialogKind
import kotlinx.serialization.KSerializer
import kotlinx.serialization.Serializable
import kotlinx.serialization.descriptors.PrimitiveKind
import kotlinx.serialization.descriptors.PrimitiveSerialDescriptor
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder

/**
 * Every page the shell's back stacks hold. Serializable, so the stacks
 * survive process death; R8 keeps them (`proguard-rules.pro`).
 */
@Serializable
sealed interface UmshKey : NavKey {
    @Serializable
    data object ConversationsRoot : UmshKey

    /** A conversation, by its address (a peer's, or a group conversation's). */
    @Serializable
    data class Thread(val address: String) : UmshKey

    /**
     * A group conversation's Conversation info (`conversation-info.svg`),
     * above its thread, from the thread's title. Closed with the thread
     * once the conversation is gone ([ShellState.closeThreadsNotIn]).
     */
    @Serializable
    data class ConversationInfo(val address: String) : UmshKey

    /** Message requests, from the row above the conversation list or their notification. */
    @Serializable
    data object MessageRequests : UmshKey

    /** One message request, read-only, above [MessageRequests]; by where its messages are kept. */
    @Serializable
    data class RequestThread(val address: String) : UmshKey

    /** One message's details (`bubbles.svg` 6–7), from its thread. */
    @Serializable
    data class MessageDetails(val address: String, val sessionId: String, val handle: Long) : UmshKey

    @Serializable
    data object PeersRoot : UmshKey

    @Serializable
    data object MapRoot : UmshKey

    @Serializable
    data object SettingsRoot : UmshKey

    @Serializable
    data object YourIdentity : UmshKey

    /**
     * The companion radio's page: above the shell on the app-level stack,
     * or in the Settings stack as Companion radio.
     */
    @Serializable
    data object RadioDetail : UmshKey

    /** Choose a radio (`radio-picker.svg`): above the shell on the app-level stack. */
    @Serializable
    data object RadioPicker : UmshKey

    /**
     * A peer's page (`peer-page.svg`). [destination] is the stack it is on,
     * which picks its pane; null above the shell (from Radio Detail there,
     * and links). [link] is where the link that opened it came from: such
     * a page has Close, which returns there (board 5, D7).
     */
    @Serializable
    data class PeerPage(val address: String, val destination: Destination?, val link: LinkOrigin? = null) : UmshKey, PeerPageKey {
        override val peerAddress: String get() = address
    }

    /**
     * How this phone reaches a peer (`ping-route.svg` 4–5), pushed on the
     * stack of the page that opened it (D12): [destination] as that page's.
     */
    @Serializable
    data class Route(val address: String, val destination: Destination?) : UmshKey, PeerPageKey {
        override val peerAddress: String get() = address
    }

    /**
     * A peer's PFS session, pushed on the stack of the page that opened it
     * (D12).
     */
    @Serializable
    data class PfsSession(val address: String, val destination: Destination?) : UmshKey, PeerPageKey {
        override val peerAddress: String get() = address
    }

    /**
     * What a repeater reports hearing (`repeaters-discover.svg` 1–2), pushed
     * on the stack of the page that opened it (D12).
     */
    @Serializable
    data class Neighbors(val address: String, val destination: Destination?) : UmshKey, PeerPageKey {
        override val peerAddress: String get() = address
    }

    /**
     * Discover peers (`repeaters-discover.svg` 3–5): from the Peers list, or
     * aimed near [vantagePeer] by its Route page's Ask near this node, on
     * that page's stack (D12). It holds the peer, not the vantage, so a page
     * restored after process death asks where the route goes now.
     */
    @Serializable
    data class Discover(val vantagePeer: String?, val destination: Destination?) : UmshKey, PeerPageKey {
        override val peerAddress: String? get() = vantagePeer
    }

    /**
     * The manual path editor for a peer (`manual-path.svg`): a full-screen
     * dialog above the shell, from the Route page's Edit, wherever that is.
     */
    @Serializable
    data class ManualPath(val address: String) : UmshKey, PeerPageKey {
        override val peerAddress: String get() = address
    }

    /**
     * Add peer (`add-peer.svg`): from the Peers list's button, as the list's
     * detail page, or from Conversations' New message, above that list
     * (D11). [destination] is the stack it is on. Its radar keeps the
     * contact exchange open while nothing of its own covers it
     * ([ShellViewModel.meetPageCovered]).
     */
    @Serializable
    data class AddPeer(val destination: Destination) : UmshKey, MeetsNearby

    /**
     * The code page of a contact exchange (`nearby-exchange.svg` 3–4),
     * pushed over the Add peer on [destination]'s stack while both holders
     * compare codes; the exchange stays open under it. The exchange does
     * not survive process death, so a restored one closes itself
     * ([ShellState.followMeet]).
     */
    @Serializable
    data class Exchange(val destination: Destination) : UmshKey, MeetsNearby

    /**
     * Enter address (`add-peer.svg` 1–4), pushed over the Add peer on
     * [destination]'s stack: the identity field, its scan button, and the
     * import preview. [prefill] is a link scanned from Add peer's Scan code,
     * previewed at once, so its sheet never sits over a live radar; one
     * holding a private key is sealed (`GroupKeyText`): this key is saved state.
     * Deliberately not [MeetsNearby]: shown, it closes the exchange, as
     * iOS's covered radar does.
     */
    @Serializable
    data class EnterAddress(val destination: Destination, val prefill: String? = null) : UmshKey

    /**
     * The QR scanner (`qr-scanner.svg`): full screen above the shell, from
     * Scan on [destination]'s root, Add peer's Scan code, or the scan
     * button in that stack's Enter address field or Join group's field
     * ([target]). A recognized code goes back to where the scan
     * began ([ShellState.deliverScan]).
     */
    @Serializable
    data class Scanner(val target: ScanTarget, val destination: Destination) : UmshKey

    /**
     * Manage device (`manage-device.svg` 1–2, 10) for [target], pushed on
     * the stack of the page that opened it ([destination]; null above the
     * shell), as Route is (D12). Its categories push after it.
     */
    @Serializable
    data class ManageDevice(val target: ManageTarget, val destination: Destination?) : UmshKey, PeerPageKey {
        override val peerAddress: String? get() = (target as? ManageTarget.Peer)?.address
    }

    /** One of [target]'s categories (`manage-device.svg` 3–8), above its Manage device page. */
    @Serializable
    data class ManageCategory(
        val target: ManageTarget,
        @Serializable(with = ManageCategorySerializer::class) val category: UlcpManageCategory,
        val destination: Destination?,
    ) : UmshKey, PeerPageKey {
        override val peerAddress: String? get() = (target as? ManageTarget.Peer)?.address
    }

    /** Enter DFU mode (`manage-device.svg` 9): a full-screen dialog above the shell, from Maintenance. */
    @Serializable
    data class ManageDfu(val target: ManageTarget) : UmshKey, PeerPageKey {
        override val peerAddress: String? get() = (target as? ManageTarget.Peer)?.address
    }

    /**
     * Join network, Add network or Edit network (`manage-connectivity.svg`
     * 3): a full-screen dialog above the shell, from [target]'s Wi-Fi page.
     * [ssid] is the network's name as lowercase hex (empty for one the
     * operator names); [offered] the security modes a scan heard it offer.
     */
    @Serializable
    data class ManageWifiNetwork(
        val target: ManageTarget,
        val ssid: String,
        val kind: WifiDialogKind,
        val offered: Int? = null,
    ) : UmshKey, PeerPageKey {
        override val peerAddress: String? get() = (target as? ManageTarget.Peer)?.address
    }

    /**
     * The searchable list of time zones (iOS `RemoteTimeZonePicker`), above
     * [target]'s Time page on the same stack. [rule] is the zone the page
     * holds, checked in the list. A zone chosen goes back to the Time page
     * ([ShellState.deliverZone]), which takes it as an edit.
     */
    @Serializable
    data class ManageTimeZones(val target: ManageTarget, val destination: Destination?, val rule: String) : UmshKey, PeerPageKey {
        override val peerAddress: String? get() = (target as? ManageTarget.Peer)?.address
    }

    /**
     * MeshCore (iOS `RemoteMeshCoreScreen`): above [target]'s Repeater
     * page on the same stack, editing the MeshCore half of its category.
     */
    @Serializable
    data class ManageMeshCore(val target: ManageTarget, val destination: Destination?) : UmshKey, PeerPageKey {
        override val peerAddress: String? get() = (target as? ManageTarget.Peer)?.address
    }

    /**
     * Regions for this place (`region-suggestion.svg`): a full-screen
     * dialog above the shell, from a repeater editor's Update based on
     * location. What it suggests goes back to [origin], the editor that
     * opened it ([ShellState.deliverRegions]); nothing is sent from here.
     */
    @Serializable
    data class RegionSuggestion(val origin: String, val request: RegionRequest) : UmshKey {
        /** Where Choose on map hands its place back: this dialog. */
        val pickerOrigin: String get() = "regions/$origin"
    }

    /**
     * Choose a place (`place-picker.svg`): a full-screen dialog above the
     * shell. It opens at [latitude], [longitude] when both are given, else on
     * the world; [precision] draws the cell and offers the Cell choice, and
     * null offers none. The place chosen goes back to [origin], the page
     * that opened it ([ShellState.deliverPlace]); nothing is sent from here.
     */
    @Serializable
    data class PlacePicker(val origin: String, val latitude: Double?, val longitude: Double?, val precision: Int?) : UmshKey

    /**
     * Choose nodes for a list (`node-picker.svg` 2–6): a full-screen dialog
     * above the shell. [use] says which list, [chosen] the addresses it
     * already holds, [excluded] those it never takes, and [limit] the most
     * it can hold. The nodes chosen go back to [origin], the page that
     * opened it ([ShellState.deliverNodes]); nothing is sent from here.
     */
    @Serializable
    data class NodePicker(
        val origin: String,
        val use: NodePickerUse,
        val chosen: List<String>,
        val excluded: List<String> = emptyList(),
        val limit: Int? = null,
    ) : UmshKey

    /**
     * Set up a device (`device-setup.svg`): a full-screen flow above the
     * shell, from Settings, with its own inner stack. Nothing of the flow
     * is restored: after process death it opens at the goal chooser.
     */
    @Serializable
    data object DeviceSetup : UmshKey

    /** Settings › Notifications. */
    @Serializable
    data object Notifications : UmshKey

    /** Settings › Routing (`settings.svg` 3–4): this phone's default reach. */
    @Serializable
    data object Routing : UmshKey

    /** Settings › Storage (`settings.svg` 6): the space used, and Start over. */
    @Serializable
    data object Storage : UmshKey

    /** Settings › About UMSH (`settings.svg` 8). */
    @Serializable
    data object About : UmshKey

    /** Settings › Diagnostics (`settings.svg` 7, P4-D14): versions, this app's log, Share diagnostics. */
    @Serializable
    data object Diagnostics : UmshKey

    /** About UMSH › Open-source licenses: above About, in the same pane. */
    @Serializable
    data object Licenses : UmshKey

    /** Settings › Groups (`groups.svg` 1–3): the groups this phone joined. */
    @Serializable
    data object Groups : UmshKey

    /**
     * A group's page (`groups.svg` 10–13), by its record ID: above Groups in
     * Settings, or above Conversation info on Conversations ([destination],
     * the stack it is on, which picks its pane). Closed once this phone no
     * longer has it joined ([ShellState.closeGroupPagesNotIn]).
     */
    @Serializable
    data class GroupPage(val id: String, val destination: Destination = Destination.Settings) : UmshKey

    /**
     * Join group (`groups.svg` 5–9): a full-screen dialog above the
     * shell, from Groups, a group link ([input] filled in and looked
     * up), or New group chat ([forChat]: the join opens the group's
     * conversation, as joining from Settings does not). An [input] holding
     * a private key is sealed (`GroupKeyText`): this key is saved state.
     * [opening] tells one link's opening from the next, so the same link
     * opened again starts Join group over rather than keeping the page
     * it replaces; 0 for every other opening.
     */
    @Serializable
    data class GroupJoin(val input: String? = null, val forChat: Boolean = false, val opening: Long = 0) : UmshKey

    /** New private group (`groups.svg` 4): a full-screen dialog above the shell, from Groups. */
    @Serializable
    data object GroupCreate : UmshKey

    /** The app-level stack's root: the shell itself, with its destinations. */
    @Serializable
    data object Shell : UmshKey
}

/**
 * A page about one stored peer: closed, with whatever is above it, once
 * [peerAddress] is no longer stored ([ShellState.closePeerPagesNotIn]).
 * Null for a page that names no peer.
 */
interface PeerPageKey {
    val peerAddress: String?
}

/**
 * A page that keeps Add peer's contact exchange open while it is the
 * selected destination's top page ([MeetPresence]).
 */
interface MeetsNearby

/** Where a scan began, and so where its code is previewed. */
@Serializable
enum class ScanTarget {
    /** Scan in a root's top app bar: the preview opens as a sheet over the root (`qr-scanner.svg` 3). */
    Root,

    /** Enter address's field scan button: the field is filled and previewed. Its name is saved, so it stays. */
    AddPeerField,

    /** Add peer's Scan code tile: the code is routed ([com.voria.umsh.features.peers.AddPeerScanRoute]). */
    AddPeer,

    /** Join group's field: the field is filled and looked up (`groups.svg` 5). */
    JoinGroupField,

    /** A node picker's search: the field is filled, and lists the node the code names. */
    NodePickerField,
}

/**
 * Which list a node picker chooses for: its title, and the filter it opens
 * on. By name in saved state, so a name stays.
 */
@Serializable
enum class NodePickerUse(@StringRes val title: Int, val startingFilter: PeerFilter?) {
    /** The nodes a managed device reaches on its own. */
    DevicePeers(R.string.manage_peer_nodes_add_peers, null),

    /** The nodes that may change a managed device's settings. */
    DeviceAdministrators(R.string.manage_peer_nodes_add_administrators, PeerFilter.People),
}

/**
 * What a page above another hands back to it (§2.3), waiting until the
 * page it is for ([origin]) takes it. Saved with the stacks.
 */
sealed interface PendingResult {
    val origin: String

    /** A code the scanner recognized, waiting for the page the scan began on. */
    data class Scan(val target: ScanTarget, val destination: Destination, val text: String) : PendingResult {
        override val origin: String get() = origin(target, destination)

        companion object {
            fun origin(target: ScanTarget, destination: Destination) = "scan/${target.name}/${destination.name}"
        }
    }

    /**
     * A place the picker chose: the crosshair unrounded, and the grid chosen
     * for it (null where none was offered). Absolute, so it always applies.
     */
    data class Place(override val origin: String, val latitude: Double, val longitude: Double, val precision: Int?) : PendingResult

    /** A time zone chosen from the list: the rule a device holds. Absolute, so it always applies. */
    data class Zone(override val origin: String, val rule: String) : PendingResult

    /**
     * Regions for this place's choice: a complete list and tag, adopted
     * only while the editor still holds the base it was computed against.
     */
    data class Regions(override val origin: String, val outcome: RegionsOutcome) : PendingResult

    /** Nodes chosen for the list [use] names, by address, first chosen first. Added to whatever the list holds then. */
    data class Nodes(override val origin: String, val use: NodePickerUse, val addresses: List<String>) : PendingResult
}

/**
 * A category in a key, by its name: the bindings' enum carries no
 * serializer of its own. A name this build no longer has restores as Power
 * rather than failing the whole stack's restore.
 */
object ManageCategorySerializer : KSerializer<UlcpManageCategory> {
    override val descriptor: SerialDescriptor = PrimitiveSerialDescriptor("com.voria.umsh.ManageCategory", PrimitiveKind.STRING)

    override fun serialize(encoder: Encoder, value: UlcpManageCategory) = encoder.encodeString(value.name)

    override fun deserialize(decoder: Decoder): UlcpManageCategory {
        val name = decoder.decodeString()
        return UlcpManageCategory.entries.firstOrNull { it.name == name } ?: UlcpManageCategory.POWER
    }
}
