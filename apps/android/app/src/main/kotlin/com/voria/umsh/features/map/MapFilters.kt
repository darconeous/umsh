package com.voria.umsh.features.map

import com.voria.umsh.models.Capabilities
import com.voria.umsh.models.MapNode
import com.voria.umsh.models.PeerSummary

/**
 * Which tier of node the map draws (iOS `MapTierFilter`). The map's subject
 * is every node that reported a location, mostly heard and never saved, so
 * [All] is the default and the narrower tiers are the deliberate act.
 */
enum class MapTier(val stored: String) {
    All("all"),
    Saved("saved"),
    Favorites("favorites"),
    ;

    /** A reported neighbor this phone does not know is in no tier but [All]. */
    fun includes(peer: PeerSummary?): Boolean = when (this) {
        All -> true
        Saved -> peer?.isSaved == true
        Favorites -> peer?.isFavorite == true
    }

    /** The narrowest tier, no narrower than this one, that includes [peer]. */
    fun widened(peer: PeerSummary?): MapTier = when {
        includes(peer) -> this
        this == Favorites && Saved.includes(peer) -> Saved
        else -> All
    }

    companion object {
        fun stored(value: String?): MapTier = entries.firstOrNull { it.stored == value } ?: All
    }
}

/**
 * How recently a node must have been heard to be drawn (iOS
 * `MapRecencyFilter`): a position is worth drawing only while something
 * says the node is still there.
 */
enum class MapRecency(val stored: String, private val windowMs: Long?) {
    Hour("hour", 3_600_000L),
    Day("day", 86_400_000L),
    Week("week", 7 * 86_400_000L),
    AnyTime("any", null),
    ;

    /** A node never heard ([heardMs] null) counts only when any age does. */
    fun admits(heardMs: Long?, nowMs: Long): Boolean {
        val window = windowMs ?: return true
        heardMs ?: return false
        return nowMs - heardMs <= window
    }

    /** The narrowest window, no narrower than this one, that admits a node heard at [heardMs]. */
    fun widened(heardMs: Long?, nowMs: Long): MapRecency =
        entries.drop(ordinal).firstOrNull { it.admits(heardMs, nowMs) } ?: AnyTime

    companion object {
        val STANDARD = Day

        fun stored(value: String?): MapRecency = entries.firstOrNull { it.stored == value } ?: STANDARD
    }
}

/**
 * The map's three filters (`map.svg` 3), kept across launches under the
 * meaning of iOS's keys. Any one selected capability admits a node.
 */
data class MapFilters(
    val tier: MapTier = MapTier.All,
    /** Capability bits; empty is "Any capability". */
    val capabilities: Int = 0,
    val recency: MapRecency = MapRecency.STANDARD,
) {
    /**
     * Anything other than the defaults narrows the map. The default recency
     * is not a filter the reader chose, so it is neither named nor cleared.
     */
    val isFiltered: Boolean
        get() = tier != MapTier.All || capabilities != 0 || recency != MapRecency.STANDARD

    fun passes(node: MapNode, nowMs: Long): Boolean =
        tier.includes(node.peer) &&
            (capabilities == 0 || node.capabilities.bits and capabilities != 0) &&
            recency.admits(node.heardAsOfMs, nowMs)

    /** With [capability] added, or taken away when it is chosen. */
    fun toggling(capability: Int): MapFilters = copy(capabilities = capabilities xor capability)

    /**
     * Each filter that hides [node] widened just far enough to show it: the
     * reader asked to see this node, and a map that flies to an empty spot
     * answers nothing.
     */
    fun revealing(node: MapNode, nowMs: Long): MapFilters = MapFilters(
        tier = tier.widened(node.peer),
        capabilities = widenedCapabilities(capabilities, node.capabilities),
        recency = recency.widened(node.heardAsOfMs, nowMs),
    )

    companion object {
        val DEFAULT = MapFilters()

        /**
         * [wanted], with as little added as admits a node offering [has]: the
         * first of its capabilities the menu offers, or no filter at all
         * when it offers none of them.
         */
        fun widenedCapabilities(wanted: Int, has: Capabilities): Int {
            if (wanted == 0 || wanted and has.bits != 0) return wanted
            val first = Capabilities.NAMED.firstOrNull { has.contains(it) } ?: return 0
            return wanted or first
        }
    }
}
