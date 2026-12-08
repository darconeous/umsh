package com.voria.umsh.features.peers

import com.voria.umsh.designsystem.RailLeg
import com.voria.umsh.designsystem.RailStop
import com.voria.umsh.models.PeerSummary
import com.voria.umsh.models.PingDirection
import com.voria.umsh.models.PingHop
import com.voria.umsh.models.PingRoute
import com.voria.umsh.models.PingRow
import com.voria.umsh.models.PingStop
import com.voria.umsh.models.RepeaterHint
import com.voria.umsh.models.RouteKind
import com.voria.umsh.models.RouteState
import com.voria.umsh.models.RouteSummary

/** A path to draw: its stops (this phone first, the peer last) and the legs between. */
data class PathLayout(val stops: List<RailStop>, val legs: List<RailLeg>, val tentative: Boolean = false) {
    /** The repeaters among [stops], in send order. */
    val repeaters: List<RepeaterHint> get() = stops.filterIsInstance<RailStop.Repeater>().map { it.hint }

    /** The same path, each repeater named by [named] (one entry per repeater, in order). */
    fun named(named: List<PeerSummary?>): PathLayout {
        var index = 0
        return copy(
            stops = stops.map { stop ->
                if (stop is RailStop.Repeater) stop.copy(named = named.getOrNull(index++)) else stop
            },
        )
    }

    /** Whether any repeater's name was guessed from its hint: the ambiguity footer's cue. */
    val hasGuessedNames: Boolean get() = stops.any { it is RailStop.Repeater && it.named != null }
}

private fun repeaterStops(hints: List<RepeaterHint>, enteredByHand: Boolean = false): List<RailStop.Repeater> =
    hints.mapIndexed { index, hint ->
        RailStop.Repeater(hint, preceding = hints.take(index).map { it.octets }, enteredByHand = enteredByHand)
    }

/** A cached route's path (iOS `RouteScreen.legs`). */
object RouteLegs {
    fun of(route: RouteState, radioName: String?): PathLayout = when (route) {
        RouteState.Loading, RouteState.Unavailable ->
            PathLayout(listOf(RailStop.Phone(radioName), RailStop.Peer), listOf(RailLeg.Pending), tentative = true)
        is RouteState.Loaded -> of(route.route, radioName)
    }

    /**
     * Numbered in send order. A flood names no repeaters, so its one leg is
     * a dashed stretch for the hops it spent; nothing learned is a dashed
     * leg. A held path's hops are its own: one that names no known node
     * could only have been typed in ([named] marks it, once names are in).
     */
    fun of(route: RouteSummary, radioName: String?): PathLayout {
        val stops = listOf(RailStop.Phone(radioName)) + repeaterStops(route.hints, enteredByHand = route.isHeld) + RailStop.Peer
        val legs: List<RailLeg> = when {
            route.kind == RouteKind.Unknown && !route.isHeld -> listOf(RailLeg.Pending)
            route.kind == RouteKind.Flood && route.hints.isEmpty() && !route.isHeld ->
                listOf(route.floodHops?.takeIf { it > 0 }?.let { RailLeg.Unnamed(it) } ?: RailLeg.Pending)
            else -> (1..route.hints.size + 1).map { RailLeg.Numbered(it) }
        }
        return PathLayout(stops, legs, tentative = route.kind == RouteKind.Unknown && !route.isHeld)
    }
}

/** How a stretch of one of a ping's rails is drawn. */
enum class RailStyle {
    /** The way is known here. */
    Solid,

    /** Not reported, lost from its trace, or not answered yet. */
    Dotted,
}

/**
 * A ping's two ways to draw (iOS `PingRoute`'s helpers): the core's rows
 * and hops, the way out down the start rail and the way back up the end
 * one, with the node each repeater row most likely is once names are in.
 */
data class TwoWayLayout(
    val route: PingRoute,
    /** One entry per row: the node a repeater row's hint most likely names. */
    val names: List<PeerSummary?> = emptyList(),
    /** Nothing known of either way yet: both rails dotted, no hops. */
    val pending: Boolean = false,
    /** Nothing came back: the pending rails, broken. */
    val broken: Boolean = false,
) {
    val rows: List<PingRow> get() = route.rows

    /** The node row [row] most likely is, when it is a repeater that names one. */
    fun name(row: Int): PeerSummary? = names.getOrNull(row)

    /** The repeater rows' hints, top to bottom: both ways' repeaters, each once. */
    val hints: List<RepeaterHint> get() = rows.mapNotNull { (it.stop as? PingStop.Repeater)?.hint }

    /** The same path, each repeater row named by [named] (one entry per repeater row, in order). */
    fun named(named: List<PeerSummary?>): TwoWayLayout {
        var index = 0
        return copy(names = rows.map { if (it.stop is PingStop.Repeater) named.getOrNull(index++) else null })
    }

    /** Whether any repeater's name was guessed from its hint: the ambiguity footer's cue. */
    val hasGuessedNames: Boolean get() = names.any { it != null }

    /** How [direction]'s rail is drawn through [gap], between rows `gap − 1` and `gap`. */
    fun railStyle(direction: PingDirection, gap: Int): RailStyle {
        if (pending) return RailStyle.Dotted
        val lost = when (direction) {
            PingDirection.Out -> if (!route.outReported) return RailStyle.Dotted else route.outLost
            PingDirection.Back -> route.backLost
        }
        return if (lost != null && gap > lost.fromRow && gap <= lost.toRow) RailStyle.Dotted else RailStyle.Solid
    }

    /** The hops drawn in [gap], the way out's first. */
    fun hops(gap: Int): List<PingHop> = route.hops.filter { it.gap == gap }

    companion object {
        fun of(route: PingRoute) = TwoWayLayout(route)

        /** Before an answer: this phone and the peer, both rails dotted. */
        fun waiting() = TwoWayLayout(PingRoute.Unreported, pending = true)

        /** No answer came: the waiting rails, broken. */
        fun timedOut() = TwoWayLayout(PingRoute.Unreported, pending = true, broken = true)
    }
}
