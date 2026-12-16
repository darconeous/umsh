package com.voria.umsh.features.peers.nodepicker

import com.voria.umsh.features.peers.ImportCheck
import com.voria.umsh.features.peers.PeerFilter
import com.voria.umsh.features.peers.PeerImport
import com.voria.umsh.features.peers.PeerSearch
import com.voria.umsh.features.peers.PeerSort
import com.voria.umsh.models.DisplayNames
import com.voria.umsh.models.PeerRole
import com.voria.umsh.models.PeerSummary
import com.voria.umsh.models.SignatureState
import com.voria.umsh.models.peersByName
import com.voria.umsh.models.unrecordedPeer
import com.voria.umsh.services.format.Collation

/** What arranges a node picker's rows: the search, the filter and the order. */
data class NodePickerArrangement(
    val query: String = "",
    /** Null shows every node. */
    val filter: PeerFilter? = null,
    val sort: PeerSort = PeerSort.Alphabetical,
) {
    val isSearching: Boolean get() = query.isNotBlank()

    companion object {
        /** The orders a picker offers: a node being chosen may have no conversation to order by. */
        val SORTS = listOf(PeerSort.Alphabetical, PeerSort.RecentlyHeard)
    }
}

/**
 * What a node picker shows (iOS `NodePickerListing`). With no search, the
 * saved nodes. A search reaches every recorded node; one that is a whole
 * address, key or link names one node, shown whatever the filter says and
 * whether or not this phone has ever heard of it.
 */
data class NodePickerListing(
    val arrangement: NodePickerArrangement,
    /** Saved favorites; empty while searching, when they are among [saved]. */
    val favorites: List<PeerSummary> = emptyList(),
    val saved: List<PeerSummary> = emptyList(),
    /** Recorded but not saved; only a search shows them. */
    val discovered: List<PeerSummary> = emptyList(),
    /** The node the search names, when this phone has no record of it. */
    val unrecorded: PeerSummary? = null,
    /** Nothing is listed, and lifting the filter would change that. */
    val hiddenByFilter: Boolean = false,
) {
    val isEmpty: Boolean get() = favorites.isEmpty() && saved.isEmpty() && discovered.isEmpty() && unrecorded == null

    companion object {
        /** [excluded] holds addresses never listed, even when the search names one. */
        fun of(
            peers: List<PeerSummary>,
            excluded: Set<String>,
            arrangement: NodePickerArrangement,
            names: DisplayNames,
            collation: Collation,
        ): NodePickerListing {
            val offered = peers.filter { it.address !in excluded }
            if (arrangement.isSearching) {
                named(arrangement.query)?.let { return naming(it, offered, excluded, arrangement) }
            }
            val reachable = offered.filter {
                if (arrangement.isSearching) PeerSearch.matches(it, arrangement.query) else it.listedUnsearched
            }
            val listed = reachable.filter { admits(arrangement.filter, it) }.sortedWith(order(arrangement.sort, names, collation))
            val hidden = listed.isEmpty() && reachable.isNotEmpty()
            return if (arrangement.isSearching) {
                val (saved, discovered) = listed.partition { it.listedUnsearched }
                NodePickerListing(arrangement, saved = saved, discovered = discovered, hiddenByFilter = hidden)
            } else {
                val (favorites, saved) = listed.partition { it.isFavorite }
                NodePickerListing(arrangement, favorites = favorites, saved = saved, hiddenByFilter = hidden)
            }
        }

        private fun naming(
            named: PeerSummary,
            offered: List<PeerSummary>,
            excluded: Set<String>,
            arrangement: NodePickerArrangement,
        ): NodePickerListing {
            if (named.address in excluded) return NodePickerListing(arrangement)
            val known = offered.firstOrNull { it.address == named.address }
            return when {
                known == null -> NodePickerListing(arrangement, unrecorded = named)
                known.listedUnsearched -> NodePickerListing(arrangement, saved = listOf(known))
                else -> NodePickerListing(arrangement, discovered = listOf(known))
            }
        }

        /** Whether [filter] lists [peer], by what it says it is. */
        fun admits(filter: PeerFilter?, peer: PeerSummary): Boolean = when (filter) {
            null -> true
            // A person saved by address may never have said what they are. This
            // phone's own radio may not have either, and is nobody.
            PeerFilter.People -> peer.offersTextMessages || (peer.role == PeerRole.Unknown && peer.isSaved && !peer.isCompanionRadio)
            PeerFilter.Sensors -> peer.role == PeerRole.Sensor || peer.role == PeerRole.Tracker
            PeerFilter.Repeaters -> peer.likelyRepeater
        }

        private fun order(sort: PeerSort, names: DisplayNames, collation: Collation): Comparator<PeerSummary> {
            val byName = peersByName(names, collation)
            return when (sort) {
                // Never heard last.
                PeerSort.RecentlyHeard -> compareByDescending<PeerSummary> { it.lastHeardAtMs ?: Long.MIN_VALUE }.then(byName)
                PeerSort.Alphabetical, PeerSort.LatestMessage -> byName
            }
        }

        /**
         * The node a whole address, key or `umsh:` link names, as one this
         * phone has no record of; null for any other text. A link's claims
         * are the node's own only if its signature holds.
         */
        fun named(text: String): PeerSummary? {
            val preview = (PeerImport.check(text) as? ImportCheck.Node)?.preview ?: return null
            return unrecordedPeer(preview.address, preview.hint, preview.identity?.takeIf { it.signature != SignatureState.Invalid })
        }
    }
}

/** Saved, or this phone's own radio: what the Peers list shows before anything is searched for. */
private val PeerSummary.listedUnsearched: Boolean get() = isSaved || isCompanionRadio
