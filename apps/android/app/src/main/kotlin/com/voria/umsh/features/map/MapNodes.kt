package com.voria.umsh.features.map

import com.voria.umsh.designsystem.PeerAvatarShape
import com.voria.umsh.designsystem.isolated
import com.voria.umsh.features.peers.PeerDistance
import com.voria.umsh.models.DisplayNames
import com.voria.umsh.models.MapNode
import com.voria.umsh.models.Octets
import com.voria.umsh.models.PeerSummary
import com.voria.umsh.services.format.Collation

/**
 * What the map's rows are called, with the fallback words already in the
 * reader's language: a peer's display name; else the name a repeater
 * relayed for it (as iOS); else "Repeater hint 8C*".
 */
data class MapNaming(
    val names: DisplayNames,
    /** `repeater_hint_row`, with `%1$s` for the hint. */
    val repeaterHintFormat: String,
) {
    fun title(node: MapNode): String =
        node.peer?.let(names::peer)
            ?: node.relayedName?.takeIf { it.isNotBlank() }
            ?: repeaterHintFormat.format(isolated(node.hint.text))
}

/** A row's second line, before it has words: who said so and when, or when it was heard. */
sealed interface MapSubtitle {
    /** Second-hand: who reported it, and when they last heard it, if they said. */
    data class Reported(val reporter: PeerSummary, val heardAtMs: Long?) : MapSubtitle

    /** The node's own claim: when it was last heard, and when it placed itself when that is much older. */
    data class Heard(val heardAtMs: Long, val locationFromMs: Long?) : MapSubtitle
}

/** The map's presentation rules over [MapNode]s (iOS `MapNodeListCard`'s), pure. */
object MapNodes {
    /** A claim older than the last contact by more than this earns a second age. */
    const val LOCATION_AGE_SHOWN_MS = 4 * 3_600_000L

    /** A location age at least this old reads as a date ("location from Oct 30", `map.svg` 2). */
    const val LOCATION_AGE_AS_DATE_MS = 7 * 86_400_000L

    /** The outline a pin and its row are drawn in; a node known only by a hint has no role, so a hexagon. */
    fun shape(node: MapNode): PeerAvatarShape = node.peer?.let(PeerAvatarShape::of) ?: PeerAvatarShape.Hexagon

    /**
     * One age, and a second only when it earns its place: a claim that
     * predates the last contact by more than four hours. A node never
     * heard (only ever imported) has no honest age at all.
     */
    fun subtitle(node: MapNode): MapSubtitle? {
        node.reportedBy?.let { return MapSubtitle.Reported(it, node.lastHeardAtMs) }
        val heard = node.lastHeardAtMs ?: return null
        val reported = node.reportedAtMs?.takeIf { heard - it > LOCATION_AGE_SHOWN_MS }
        return MapSubtitle.Heard(heard, reported)
    }

    /**
     * Nearest first from the radio's fix (never the phone), the title
     * breaking ties; by title when there is no fix, which at least does not
     * reorder as nodes are heard.
     */
    fun ordered(nodes: List<MapNode>, origin: LatLon?, naming: MapNaming, collation: Collation): List<MapNode> {
        val titles = nodes.associate { it.key to naming.title(it) }
        val byTitle = Comparator<MapNode> { a, b -> collation.compare(titles.getValue(a.key), titles.getValue(b.key)) }
        if (origin == null) return nodes.sortedWith(byTitle)
        val distances = nodes.associate { it.key to distanceMeters(origin, it) }
        return nodes.sortedWith(compareBy<MapNode> { distances.getValue(it.key) }.then(byTitle))
    }

    /** Between the radio's fix and the node's cell center (great circle). */
    fun distanceMeters(origin: LatLon, node: MapNode): Double =
        PeerDistance.meters(origin.latitude, origin.longitude, node.latitude, node.longitude)

    /**
     * Whether a node's cell is drawn: when it is coarse, reported (the
     * uncertainty is the point of a second-hand pin), or selected.
     */
    fun drawsCell(node: MapNode, selected: Boolean): Boolean =
        node.cellMeters != null && (node.isCoarse || node.isReported || selected)

    /**
     * The node a Show on map [pin] names: a node's own pin by its key
     * ([MapNode.ownKey]), or, when the node did not place itself, the pin
     * a repeater reported for it; a repeater's report by its key
     * ([MapNode.reportedKey]), or a known node carrying that hint. Null
     * when no pin is drawn for it.
     */
    fun find(nodes: List<MapNode>, pin: String): MapNode? {
        nodes.firstOrNull { it.key == pin }?.let { return it }
        if (pin.startsWith(OWN_PREFIX)) {
            val address = pin.removePrefix(OWN_PREFIX)
            return nodes.firstOrNull { it.peer?.address == address }
        }
        if (pin.startsWith(REPORTED_PREFIX)) {
            val hex = pin.removePrefix(REPORTED_PREFIX)
            return nodes.firstOrNull { it.hint.octets.hex() == hex }
        }
        return null
    }

    private val OWN_PREFIX = MapNode.ownKey("")
    private val REPORTED_PREFIX = MapNode.reportedKey(Octets(ByteArray(0)))

    /** The radio's own cell is drawn from this size up; smaller, it hides under the marker. */
    const val SELF_CELL_MIN_METERS = 100.0
}
