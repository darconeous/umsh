package com.voria.umsh.features.peers

import com.voria.umsh.core.MobileMeshPingLegRecord
import com.voria.umsh.core.MobileTraceSignalRecord
import com.voria.umsh.core.pingPath
import com.voria.umsh.designsystem.RailLeg
import com.voria.umsh.designsystem.RailStop
import com.voria.umsh.features.conversations.ListFixtures
import com.voria.umsh.models.Octets
import com.voria.umsh.models.PeerRole
import com.voria.umsh.models.PingDirection
import com.voria.umsh.models.PingStop
import com.voria.umsh.models.RepeaterHint
import com.voria.umsh.models.RouteKind
import com.voria.umsh.models.RouteState
import com.voria.umsh.models.RouteSummary
import com.voria.umsh.services.mobilecore.RecordMapping
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** A ping's two ways (iOS `PingRouteTests`), laid out by the core, and a route's rail (iOS `RouteScreen.legs`). */
class PathLayoutsTest {
    private val spencer = RepeaterHint(Octets(byteArrayOf(0x11, 0x22)), "9v*")
    private val seven = RepeaterHint(Octets(byteArrayOf(0x33, 0x44)), "7N*")

    private fun route(kind: RouteKind, hints: List<RepeaterHint> = emptyList(), flood: Int? = null, held: Boolean = false, heldFlood: Int? = null) =
        RouteSummary(
            kind = kind,
            hints = hints,
            hopCount = if (kind == RouteKind.Source) hints.size + 1 else null,
            floodHops = flood,
            holdRemainingMs = if (held) 60_000L else null,
            holdFloodHops = heldFlood,
            confirmedAgeMs = null,
        )

    // --- Two-way Ping (two-way-ping.svg) ----------------------------------

    private val sb = byteArrayOf(0x11, 0x22)
    private val gb = byteArrayOf(0x21, 0x32)
    private val mp = byteArrayOf(0x41, 0x52)
    private val bh = byteArrayOf(0x51, 0x62)
    private val n7 = byteArrayOf(0x33, 0x44)

    private fun leg(hops: Int?, hints: List<ByteArray>, readings: List<Pair<Int, Int>> = hints.map { -100 to 40 }, truncated: Boolean = false) =
        MobileMeshPingLegRecord(
            hopCount = hops?.toUByte(),
            routeHints = hints,
            traceSignal = readings.map { (rssi, snr) -> MobileTraceSignalRecord(rssi.toShort(), snr.toShort()) },
            truncated = truncated,
            rssiDbm = (-97).toShort(),
            snrCentibels = 65.toShort(),
        )

    /** The core's layout, as the app maps it. */
    private fun twoWay(back: MobileMeshPingLegRecord, out: MobileMeshPingLegRecord?) =
        TwoWayLayout.of(RecordMapping.pingRoute(pingPath(back, out)))

    private fun TwoWayLayout.styles(direction: PingDirection) = (1..rows.lastIndex).map { railStyle(direction, it) }

    /** Board 1: one row per repeater, tied to both rails; both rails solid; out 1 and back 3 share the first gap. */
    @Test
    fun theSamePathBothWaysSharesEveryRow() {
        val layout = twoWay(leg(3, listOf(sb, n7)), leg(3, listOf(sb, n7)))
        assertEquals(listOf(Octets(sb), Octets(n7)), layout.hints.map { it.octets })
        assertTrue(layout.rows.all { it.out && it.back })
        assertEquals(List(3) { RailStyle.Solid }, layout.styles(PingDirection.Out))
        assertEquals(List(3) { RailStyle.Solid }, layout.styles(PingDirection.Back))
        assertEquals(listOf(PingDirection.Out to 1, PingDirection.Back to 3), layout.hops(1).map { it.direction to it.number })
    }

    /** Board 2: a repeater only one way crossed is a row of its own, and named with the rest. */
    @Test
    fun differentPathsNameEveryRepeaterOfBothWays() {
        val layout = twoWay(leg(5, listOf(sb, mp, bh, n7)), leg(4, listOf(sb, gb, n7)))
        assertEquals(setOf(sb, gb, mp, bh, n7).map(::Octets).toSet(), layout.hints.map { it.octets }.toSet())
        assertEquals(5, layout.hints.size)
        val gillespie = ListFixtures.peer("Gb4d", "Gillespie Butte", role = PeerRole.Repeater)
        val index = layout.hints.indexOfFirst { it.octets == Octets(gb) }
        val named = layout.named(layout.hints.map { if (it.octets == Octets(gb)) gillespie else null })
        assertTrue(named.hasGuessedNames)
        val row = named.rows.indexOfFirst { (it.stop as? PingStop.Repeater)?.hint?.octets == Octets(gb) }
        assertEquals(gillespie, named.name(row))
        assertTrue(named.rows[row].out && !named.rows[row].back)
        assertEquals(index + 1, row)
        assertFalse(layout.hasGuessedNames)
        // A row one way crossed is set beside that way's rail.
        val oneWay = layout.rows.map { it.oneWay }
        assertEquals(listOf(null, null, PingDirection.Out, PingDirection.Back, PingDirection.Back, null, null), oneWay)
    }

    /** Board 4: a plain ack: the way out is dotted end to end and has no hops. */
    @Test
    fun aPlainAckLeavesTheWayOutDotted() {
        val layout = twoWay(leg(3, listOf(sb, n7)), null)
        assertFalse(layout.route.outReported)
        assertEquals(List(3) { RailStyle.Dotted }, layout.styles(PingDirection.Out))
        assertEquals(List(3) { RailStyle.Solid }, layout.styles(PingDirection.Back))
        assertTrue(layout.route.hops.all { it.direction == PingDirection.Back })
        // Every repeater stands beside the way back's rail; the path's ends never leave the middle.
        assertEquals(listOf(null, PingDirection.Back, PingDirection.Back, null), layout.rows.map { it.oneWay })
    }

    /** Board 7: the way out's lost stretch is dotted from this phone to its first named repeater. */
    @Test
    fun aTruncatedWayOutDotsItsLostStretch() {
        val layout = twoWay(leg(4, listOf(sb, mp, n7)), leg(4, listOf(n7), truncated = true))
        val lost = checkNotNull(layout.route.outLost)
        assertEquals(0, lost.fromRow)
        assertEquals(2, lost.unnamed)
        val styles = layout.styles(PingDirection.Out)
        assertEquals(List(lost.toRow) { RailStyle.Dotted }, styles.take(lost.toRow))
        assertTrue(styles.drop(lost.toRow).all { it == RailStyle.Solid })
        assertEquals(List(4) { RailStyle.Solid }, layout.styles(PingDirection.Back))
    }

    /** A truncated way back loses the peer's end: dotted from its last named repeater down to the peer. */
    @Test
    fun aTruncatedWayBackDotsThePeersEnd() {
        val layout = twoWay(leg(4, listOf(sb), truncated = true), leg(4, listOf(sb, mp, n7)))
        val lost = checkNotNull(layout.route.backLost)
        assertEquals(layout.rows.lastIndex, lost.toRow)
        val styles = layout.styles(PingDirection.Back)
        assertTrue(styles.take(lost.fromRow).all { it == RailStyle.Solid })
        assertTrue(styles.drop(lost.fromRow).all { it == RailStyle.Dotted })
    }

    /** Board 3 and no reply: this phone and the peer, both rails dotted, no hops; no reply breaks them. */
    @Test
    fun waitingIsDottedAndNoReplyIsBroken() {
        val waiting = TwoWayLayout.waiting()
        assertEquals(listOf(PingStop.ThisPhone, PingStop.Peer), waiting.rows.map { it.stop })
        assertEquals(RailStyle.Dotted, waiting.railStyle(PingDirection.Out, 1))
        assertEquals(RailStyle.Dotted, waiting.railStyle(PingDirection.Back, 1))
        assertTrue(waiting.route.hops.isEmpty())
        assertFalse(waiting.broken)
        assertTrue(TwoWayLayout.timedOut().broken)
    }

    // --- Route ----------------------------------------------------------

    /** `ping-route.svg` 4: numbered in send order, the radio under This phone. */
    @Test
    fun aSourceRouteIsNumberedByLeg() {
        val layout = RouteLegs.of(route(RouteKind.Source, listOf(spencer, seven)), "T1000-E")
        assertEquals(RailStop.Phone("T1000-E"), layout.stops.first())
        assertEquals(listOf(RailLeg.Numbered(1), RailLeg.Numbered(2), RailLeg.Numbered(3)), layout.legs)
        assertFalse(layout.tentative)
        assertFalse((layout.stops[1] as RailStop.Repeater).enteredByHand)
    }

    @Test
    fun aFloodIsOneDashedStretchForItsHopsAndNothingLearnedIsPending() {
        assertEquals(listOf(RailLeg.Unnamed(2)), RouteLegs.of(route(RouteKind.Flood, flood = 2), null).legs)
        assertEquals(listOf(RailLeg.Pending), RouteLegs.of(route(RouteKind.Flood, flood = 0), null).legs)
        val unknown = RouteLegs.of(route(RouteKind.Unknown), null)
        assertEquals(listOf(RailLeg.Pending), unknown.legs)
        assertTrue(unknown.tentative)
        assertTrue(RouteLegs.of(RouteState.Unavailable, null).tentative)
    }

    /** `ping-route.svg` 5: a held path's hops are its own; one naming no known node reads "Entered by hand". */
    @Test
    fun aHeldPathsHopsAreMarkedAsItsOwn() {
        val layout = RouteLegs.of(route(RouteKind.Source, listOf(spencer, seven), held = true, heldFlood = 1), null)
        assertEquals(3, layout.legs.size)
        assertTrue(layout.stops.filterIsInstance<RailStop.Repeater>().all { it.enteredByHand })
    }
}
