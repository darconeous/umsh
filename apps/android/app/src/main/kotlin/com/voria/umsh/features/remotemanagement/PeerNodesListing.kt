package com.voria.umsh.features.remotemanagement

import com.voria.umsh.app.NodePickerUse
import com.voria.umsh.core.MobileKeyEntryRecord
import com.voria.umsh.core.MobileKeyTable
import com.voria.umsh.core.inspectPublicIdentityBytes
import com.voria.umsh.models.DisplayNames
import com.voria.umsh.models.PeerSummary
import com.voria.umsh.models.peersByName
import com.voria.umsh.models.unrecordedPeer
import com.voria.umsh.services.format.Collation
import com.voria.umsh.services.mobilecore.RecordMapping

/**
 * A device's key table as nodes, in the order the page lists them (iOS
 * `RemotePeerNodesListing`): by name, then those nobody has named, then
 * bytes that are no key. This phone stands apart from the rest.
 */
class PeerNodesListing private constructor(
    /** This phone's own entry; null when the table does not hold it. */
    val phone: MobileKeyEntryRecord?,
    val rows: List<Row>,
    /** Every entry that reads as a node, this phone's included. */
    val addresses: Set<String>,
    /** How many entries the table holds. */
    val count: Int,
) {
    /** One entry other than this phone's. */
    class Row(
        /** What the device holds. */
        val key: ByteArray,
        /** The node it names; null when the bytes are not a key. */
        val peer: PeerSummary?,
        /** The device takes its removal over this link. */
        val removable: Boolean,
    ) {
        /** What tells the row from the others, whatever it is called and wherever it stands. */
        val id: String = ValueFormats.hex(key)
    }

    companion object {
        fun of(entries: List<MobileKeyEntryRecord>, peers: List<PeerSummary>, names: DisplayNames, collation: Collation): PeerNodesListing {
            val identities = entries.map { entry -> runCatching { inspectPublicIdentityBytes(entry.key) }.getOrNull() }
            val addresses = identities.mapNotNullTo(LinkedHashSet()) { it?.canonicalAddress }
            val known = peers.filter { it.address in addresses }.associateBy { it.address }
            val order = peersByName(names, collation)
            val rows = entries.zip(identities)
                .filterNot { (entry, _) -> entry.isThisPhone }
                .map { (entry, identity) ->
                    Row(
                        entry.key,
                        identity?.let { known[it.canonicalAddress] ?: unrecordedPeer(it.canonicalAddress, RecordMapping.hint(it)) },
                        entry.removable,
                    )
                }
                .sortedWith { a, b ->
                    when {
                        a.peer != null && b.peer != null -> order.compare(a.peer, b.peer)
                        else -> (a.peer == null).compareTo(b.peer == null)
                    }
                }
            return PeerNodesListing(entries.firstOrNull { it.isThisPhone }, rows, addresses, entries.size)
        }
    }
}

/** The device's table a node picker's choice goes to. */
val NodePickerUse.keyTable: MobileKeyTable
    get() = when (this) {
        NodePickerUse.DevicePeers -> MobileKeyTable.PEERS
        NodePickerUse.DeviceAdministrators -> MobileKeyTable.ADMINISTRATORS
    }
