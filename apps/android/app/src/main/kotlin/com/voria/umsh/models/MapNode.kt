package com.voria.umsh.models

import com.voria.umsh.core.MobileMapNodeRecord
import com.voria.umsh.core.MobileMapPinKind

/**
 * One node's reported location, ready to draw (iOS `MapNode`): the core's
 * pin (`MobileMapNodeRecord`) joined to the peers read in the same state
 * answer, so a pin and the row it names always come from one snapshot.
 * Which pins exist, and what "heard" means, is the core's rule; titles,
 * filters, cells and order are the map's.
 */
data class MapNode(
    /**
     * What the map selects it by: a node's own pin by its address, a
     * repeater's report by the hint it gave (a matched one by the node's
     * own hint), as iOS keys them. Unique within one answer.
     */
    val key: String,
    /**
     * The node this pin is, when this phone knows it: the node whose own
     * identity placed it, or a known node a repeater placed. Null for a
     * neighbor known only by its hint, which has no page.
     */
    val peer: PeerSummary?,
    val hint: NodeHint,
    val isFavorite: Boolean,
    /** The repeater whose neighbor listing placed this pin; null when the node placed itself. */
    val reportedBy: PeerSummary?,
    /** The name the repeater relayed for the node; null for an own pin. */
    val relayedName: String?,
    val latitude: Double,
    val longitude: Double,
    /** How wide the reported cell is: a location names a cell, not a point. */
    val cellMeters: Double?,
    /** When the claim was made: the identity's own timestamp, or the repeater's answer. */
    val reportedAtMs: Long?,
    /** When the node was last heard: by this phone for its own pins, by the reporting repeater for reported ones. */
    val lastHeardAtMs: Long?,
    /** What the recency filter measures; null when nothing places the node on the air at all. */
    val heardAsOfMs: Long?,
    /** What it says it can do; a reported neighbor is always a repeater. */
    val capabilities: Capabilities,
    /**
     * Whether the claim may be attributed to the node at all. A repeater's
     * report is authenticated to the repeater, so it always is.
     */
    val isAttributable: Boolean,
) {
    /** What a repeater said rather than what the node said. */
    val isReported: Boolean get() = reportedBy != null

    /** Cells this coarse cover a city or more; a marker alone would read as an address. */
    val isCoarse: Boolean get() = (cellMeters ?: 0.0) >= COARSE_CELL_METERS

    companion object {
        /** A cell at least this wide is always drawn. */
        const val COARSE_CELL_METERS = 5_000.0

        /** The key of a node's own pin. */
        fun ownKey(address: String) = "node:$address"

        /** The key of a repeater's report, by the hint it carries. */
        fun reportedKey(hint: Octets) = "hint:${hint.hex()}"

        /**
         * Every pin the core gave, in its order (own pins by row, reported
         * pins by hint), joined to [peers]. An own pin whose node is not
         * among them, or a report whose reporter is not, has nothing to hang
         * from and is left out (the same answer carries both, so neither
         * happens in practice).
         */
        fun nodes(records: List<MobileMapNodeRecord>, peers: List<PeerSummary>): List<MapNode> {
            val byAddress = HashMap<String, PeerSummary>(peers.size)
            for (peer in peers) byAddress.putIfAbsent(peer.address, peer)
            return records.mapNotNull { record ->
                val peer = record.address?.let(byAddress::get)
                val recordHint = Octets(record.hint)
                val reportedBy: PeerSummary?
                val key: String
                when (record.kind) {
                    MobileMapPinKind.OWN -> {
                        peer ?: return@mapNotNull null
                        key = ownKey(peer.address)
                        reportedBy = null
                    }
                    MobileMapPinKind.REPORTED -> {
                        reportedBy = record.reporterAddress?.let(byAddress::get) ?: return@mapNotNull null
                        key = reportedKey(recordHint)
                    }
                }
                MapNode(
                    key = key,
                    peer = peer,
                    hint = peer?.hint ?: NodeHint(recordHint, record.hintText ?: recordHint.hex().uppercase()),
                    isFavorite = peer?.isFavorite == true,
                    reportedBy = reportedBy,
                    relayedName = record.relayedName,
                    latitude = record.latitude,
                    longitude = record.longitude,
                    cellMeters = record.cellMeters,
                    reportedAtMs = record.reportedAtMs,
                    lastHeardAtMs = record.lastHeardAtMs,
                    heardAsOfMs = record.heardAsOfMs,
                    capabilities = Capabilities(record.capabilityBits.toInt()),
                    isAttributable = record.attributable,
                )
            }
        }
    }
}
